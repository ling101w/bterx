# BTERX 当前系统架构（`design-v2.6.2` · 统一指挥官 + 动态预算/续时边界 + 统一并发限流与工程加固）

> **权威性声明**：本文件严格对应 `design-v2.6.2`（含 `CHG-004` 与 `CHG-005` 工程加固）时刻的真实代码实现，每一项架构能力均标注真实源码位置；未实现能力不写入本文件。

## 1. 整体架构图

```mermaid
flowchart TD
    User["用户 / WebUI (Next.js embedui)"] --> API["HTTP Server & Manager<br/>server/server.go (重启孤儿智能对账) · server/manager.go"]
    API --> Goals["目标拆解 Goals<br/>轻量小工具 parse_scope_targets / batch_import_scope<br/>agent/goals.go"]
    Goals --> PG[("PostgreSQL 黑板<br/>精简工具集 · 已退役 WORKPAD 工具")]

    API --> Engine["任务引擎 Engine<br/>server/engine.go"]
    Engine --> QGate{"Quiet Gate + 探针直出<br/>last_progress_note / tool_budget<br/>server/supervisor_probe.go"}
    QGate -->|事件/闹钟/完成触发| Planner["Planner（统一任务指挥官）<br/>agent/planner.go · planner_policy.go · planner_memo.go"]
    Planner -->|add_intent(自定 tool_budget 30~600) / steer / kill / escalate| Engine
    Planner -->|极简三段备忘: 上轮要点/本轮动作/PARKED| Memo[("<taskDir>/PLANNER_MEMO.md")]
    Planner -->|核对硬指标与 confirmed 证据 -> prove_goal| Engine
    Planner -. "后台冷图分批压缩(快模型, 每轮≤6块)" .-> Compactor["冷图压缩 Compactor<br/>agent/compaction.go"]

    Engine -->|"claimNext (双车道 + 同Host互斥 + WAF冷却)<br/>Planner 自定 tool_budget 或兜底 80/180/300/400"| Worker["Worker 执行池<br/>agent/worker.go"]
    Worker -->|默认原生模式| Pi["Pi RPC 子进程 + bterx-bridge.mjs<br/>实时UTC+8时钟戳<br/>agent/worker_pi.go"]
    Worker -. 显式回退 .-> Norma["内置 Norma 会话<br/>agent/worker.go"]

    Pi -->|本地 HTTP /llm/*| PiProxy["Go 本地 LLM Proxy<br/>共享 Profile max_concurrency 信号量 + 429退避 + 故障转移<br/>server/pi_llm_proxy.go · agent/request_limiter.go"]
    PiProxy --> LLM["上游 LLM API"]
    Planner --> LLM
    Compactor --> LLM

    Pi -->|PreToolUse / PostToolUse 桥接| Guard["Guard + Intercept/Judge<br/>guard/ · intercept/"]
    Guard --> Tools["原生 Bash/Read/Write + 黑板/可选物料/KB 工具<br/>agent/tools.go · tools_insert.go · kb_query.go"]
    Tools --> PG
    Tools --> LocalFiles[("<taskDir>/briefs/asset_<id>.md<br/><taskDir>/i<id>/ (真实产物 + .tool-results/)")]
    Tools -. "全量录包(默认) 或 bterx-capture" .-> MITM["MITM 流量录制与归档<br/>traffic/"]

    PG -. "≥6新confirmed事实(按ID) & 10m冷却" .-> Dreamer["后台 Dreamer 增强拼图<br/>UTF-8安全截断 + 6类提案<br/>server/dreamer.go · agent/dreamer.go"]
    Dreamer -. "严格引用校验 -> dreamer_advice" .-> Engine

    PG -. "report_finding 触发" .-> Downstream["Reporter / Retester + 纯Go验真器<br/>evidence/verifier.go · traffic/identity_diff.go"]
```

## 2. 主循环时序图（`v2.2`）

```mermaid
sequenceDiagram
    participant U as 用户/API
    participant G as Goals (agent/goals.go)
    participant E as Engine (server/engine.go)
    participant P as Planner (agent/planner.go)
    participant W as Worker / Pi (agent/worker_pi.go)
    participant DB as PG 黑板 & 磁盘

    U->>G: 创建任务（目标 + 描述）
    G->>DB: 按需调 parse_scope_targets / batch_import_scope(exclude_hosts) + set_constraints + set_goals
    E->>P: 预取 L1 graph_overview + 极简 PLANNER_MEMO.md（Nonce 围栏包裹）
    P->>DB: add_intent(自定 tool_budget 30~600, lane, host_lock, asset_ids)
    P-->>DB: 回复末 <planner_memo> 覆写「上轮要点 / 本轮动作 / PARKED」

    E->>W: 启动 Worker（按 tool_budget 主控 + 注入 briefs/ + ≥第2轮换面纪律）
    loop 工具调用主循环
        W->>E: 工具前输出 1 句进展摘要 -> 更新 telemetry.lastProgressNote
        W->>W: PreToolUse 护栏 -> 执行 -> PostToolUse 审计 + ⏱ 现在(UTC+8) HH:MM
        W->>DB: 边发现边写 insert_assets / record_fact / report_finding(附同源软提醒)
    end
    W->>DB: 轮末自动汇总 findings/facts/目录真实产物写入 briefs/asset_<id>.md

    P->>DB: 逐字核对目标硬指标与 confirmed 证据 -> prove_goal
    alt 全部目标均 met
        P->>E: 正式结案 completePlannerTask
    else 仍有未达标目标
        P->>DB: 继续派发正交高价值意图
    end
```

## 3. 意图节点状态机（`exploration_nodes` · `kind='intent'`）

```mermaid
stateDiagram-v2
    [*] --> open: add_intent / seed
    open --> running: Engine.claimNext 领取
    running --> done: 正常完成 / 产出结论收口
    running --> exhausted: 达 tool_budget 预算或墙钟安全上限未完结
    running --> stopped: Planner kill_work（留墓碑）或取消
    running --> blocked: 审批阻塞/硬阻塞
    running --> open: 暂停恢复 / 强模型原地 escalate_work / 重启未产出孤儿回退
    running --> done: 重启或运行期 ReconcileZombieIntents 检测到已产出结论的孤儿
    exhausted --> open: ReopenIntent
    stopped --> open: ReopenIntent
    blocked --> open: ReopenIntent
    open --> paused: 人工或协调者连续失败暂停
    paused --> open: 恢复任务
    open --> deleted: 假删除（记 delete_reason）
```

## 4. 核心包与源码地图（`v2`）

| 目录 / 文件 | 核心职责 | 关键入口符号 |
|---|---|---|
| `cmd/artex/` | 入口与版本注入（构建须加 `-tags embedui`） | `main` |
| `server/server.go` | HTTP 路由、启动恢复、重启孤儿智能对账、优雅关闭排空后台 goroutine（`INV-013`） | `New`, `Close`, `restoreTaskRuntimes` (`ReconcileZombieIntents(t, 0)`) |
| `server/logsink.go` & `server/broadcast.go` | 实时日志/事件订阅广播（锁内同步关闭 + `StopDB` 2s 停机排空与可重绑，`INV-013`） | `logSinkT.add`, `logSinkT.subscribe`, `logSinkT.SetDB`, `logSinkT.StopDB`, `broadcaster` |
| `server/engine.go` & `server/engine_timeout.go` | 任务主循环、双车道领取、Host 互斥、纠偏/升档/止损、僵尸回收、动态续时原子硬顶（≤2 次 + 复活/删任务清理）、全局排空停止 | `Run`, `StopAll`, `plannerLoop`, `workerLoop`, `claimNext`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents`, `reserveDeadlineExtension`, `clearDeadlineExtensions` |
| `agent/compaction.go` & `server/task_llm.go` | 冷图后台分批压缩（优先快模型、`maxBlocksPerRun=6`、单块 90s 超时） | `Compactor`, `fastFallbackProvider` |
| `server/supervisor_probe.go` | 零成本内存遥测、单行进展与工具预算透出、WAF 冷却、复查闹钟 | `intentTelemetry.observeWithSignals`, `setToolBudget`, `RunningIntentTelemetryForPlanner` |
| `agent/request_limiter.go` & `server/pi_llm_proxy.go` | 跨 Go Agent 与 Pi Worker 统一 Profile 级 `max_concurrency` 信号量 + RPS/RPM 限流、429 自适应冷却退避、配额故障转移 | `RequestLimiter.Configure`, `RequestLimiter.Acquire`, `releaseOnCloseBody`, `llmConcurrencyGate`, `piLLMProxy.acquireSlot` |
| `server/dreamer.go` & `agent/dreamer.go` | 增强版后台无工具合成器（6 类提案 + UTF-8 安全截断 + `lastMaxFactID` 触发 + `Thinking: "disabled"`/`MaxTokens 4096→8192` + `v2.5` 逐条宽容过滤） | `maybeTriggerDreamer`, `truncateUTF8Bytes`, `buildDreamerSnapshotWithContext`, `Dreamer.Reflect` |
| `db/migrations.go` & `server/orchestration.go` | 事务型一次性启动迁移框架（`pg_advisory_xact_lock` + 失败整事务回滚且不落 flag，`INV-014`）、Agent/Tool/Prompt 种子（当前标志 `src_planner_funnel_v15`） | `DB.RunOnceMigration`, `MigrationTx`, `Server.runOnceMigration`, `seedSRCPlannerTools` |
| `agent/goals.go` | 目标拆解与轻量小工具（`parse_scope_targets` / `batch_import_scope`） | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| `agent/planner.go` & `agent/planner_policy.go` | Planner 提示词（≤2,200 字符）、工具白名单、硬规则 Hook | `plannerDefaultTmpl`, `plannerToolNames`, `plannerRoundPolicy` |
| `agent/planner_memo.go` | 零工具极简三段备忘 `<planner_memo>` 与 `PARKED:` 唤醒 | `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| `agent/commander.go` | L1 链路视图、跨资产线索、墓碑、`retract_fact`、资产备注 | `buildLayeredChainView`, `classifyFactInitialState`, `extractCrossAssetClues` |
| `agent/worker.go` & `agent/worker_pi.go` | Worker 双运行时、Pi 桥接扩展、工具次数预算收尾、实时时钟戳、压缩检查点 | `Worker.execute`, `executeWithPi`, `bterxPiBridgeJS`, `buildPiCheckpoint` |
| `agent/budget.go` | Planner 自定 `tool_budget`(30~600) + 兜底档(80/180/300/400) + 墙钟兜底 | `NormalizeToolBudget`, `ToolCallBudget`, `IntentToolCallBudget`, `IntentWallClockSafetyCeiling` |
| `agent/asset_brief.go` | 按资产跨轮 Markdown 简报（含真实目录产物）与第 2 轮起换面纪律 | `LoadAssetBrief`, `AppendAssetBrief`, `RenderAssetPivotDirective`, `RecordIntentAssetBriefs` |
| `agent/capture.go` | 执行轨迹记录与信号感知型智能摘要 | `smartToolResultSummary` |
| `agent/data_envelope.go` | 单消息随机 Nonce 围栏，防目标数据反注入 | `newDataEnvelope` |
| `agent/tools.go`, `agent/tools_insert.go`, `agent/finding_dedup_hint.go` | 黑板与资产工具集（已退役 `WORKPAD` 与独立 `Reviewer`；`report_finding` 附非阻塞同源软提醒） | `graphOverviewData`, `addIntent`, `addFinding`, `detectSameOriginFindingHint`, `insertAssets` |
| `evidence/verifier.go` & `traffic/` | 纯 Go 确定性验真器（归属下游 Reporter/Retester）、身份差异比对、MITM 录包 | `Verifier.Verify`, `IdentityDiff` |
| `guard/` & `intercept/` | 范围守卫、静态 Shell/Python 分析与模型 Judge 审查 | `Guard`, `Interceptor` |
| `db/` | PostgreSQL 表结构与探索/资产/流量/配置存储 | `db/schema.sql`, `ExplorationStore`, `AssetStore` |

## 5. 文档与扩展归档说明（`CHG-004`）

仓库早期 `docs/` 目录与外置 Python 扩展 `extensions/`（`experience/` 跨任务文本 RAG、`chain-review/` 旧版链路复盘）已在 [CHG-004](changes/CHG-004-v2.6-hardening-and-cleanup.md) 中连同耦合胶水代码一并移除；`design/` 目录现为项目唯一权威设计文档源。
