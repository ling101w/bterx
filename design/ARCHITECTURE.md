# BTERX 系统架构设计（当前实现）

> **权威性声明**：本文件严格描述当前基线（`design-v2.7`）的真实运行架构与源码落点；历史演进与取舍原因单独维护在 `design/decisions/` 与 `design/changes/` 中。

## 1. 整体架构图

```mermaid
flowchart TD
    User["用户 / WebUI (Next.js embedui)"] --> API["HTTP Server & Manager<br/>server/server.go · server/manager.go"]
    API --> Goals["目标拆解 Goals<br/>parse_scope_targets / batch_import_scope<br/>agent/goals.go"]
    Goals --> PG[("PostgreSQL 黑板<br/>探索图 · 资产台账 · 物料库 · 活动轨迹")]

    API --> Engine["任务引擎 Engine<br/>server/engine.go"]
    Engine --> QGate{"Quiet Gate + 内存探针<br/>progress / budget / anomaly<br/>server/supervisor_probe.go"}
    QGate -->|状态跃迁 / 异常 / 闹钟| Planner["Planner（统一任务指挥官）<br/>agent/planner.go · planner_policy.go · planner_memo.go"]
    Planner -->|add_intent / steer / kill / escalate| Engine
    Planner -->|三段滚动备忘| Memo[("<taskDir>/PLANNER_MEMO.md")]
    Planner -->|核对 confirmed 证据 -> prove_goal| Engine
    Planner -. "后台冷图分批压缩(快模型)" .-> Compactor["冷图压缩 Compactor<br/>agent/compaction.go"]

    Engine -->|"claimNext (双车道 + 同Host互斥 + WAF冷却)"| Worker["Worker 执行池<br/>agent/worker.go"]
    Worker -->|默认原生模式| Pi["Pi RPC 子进程 + bterx-bridge.mjs<br/>agent/worker_pi.go"]
    Worker -. 回退模式 .-> Norma["内置 Norma 会话<br/>agent/worker.go"]

    Pi -->|本地 HTTP /llm/*| PiProxy["Go 本地 LLM Proxy<br/>共享 Profile max_concurrency 信号量 + 429退避 + 故障转移<br/>server/pi_llm_proxy.go · agent/request_limiter.go"]
    PiProxy --> LLM["上游 LLM API"]
    Planner --> LLM
    Compactor --> LLM

    Pi -->|PreToolUse / PostToolUse 桥接| Guard["Guard + Intercept/Judge<br/>guard/ · intercept/"]
    Guard --> Tools["原生命令行/文件工具 + 黑板/资产/物料/KB 工具<br/>agent/tools.go · tools_insert.go · kb_query.go"]
    Tools --> PG
    Tools --> LocalFiles[("<taskDir>/briefs/asset_<id>.md<br/><taskDir>/i<id>/ (脚本产物 + .tool-results/)")]
    Tools -. "全量录包(默认) 或 bterx-capture" .-> MITM["MITM 流量录制与归档<br/>traffic/"]

    PG -. "≥6新confirmed事实 & 10m冷却" .-> Dreamer["后台 Dreamer 只读拼图<br/>server/dreamer.go · agent/dreamer.go"]
    Dreamer -. "原文引用校验 -> dreamer_advice" .-> Engine

    PG -. "report_finding 触发" .-> Downstream["Reporter / Retester + 纯Go验真器<br/>evidence/verifier.go · traffic/identity_diff.go"]
```

## 2. 主循环时序图

```mermaid
sequenceDiagram
    participant U as 用户 / API
    participant G as Goals (agent/goals.go)
    participant E as Engine (server/engine.go)
    participant P as Planner (agent/planner.go)
    participant W as Worker (agent/worker_pi.go)
    participant DB as PG 黑板 & 任务目录

    U->>G: 创建任务（描述 + 目标 + 约束）
    G->>DB: 解析范围并导入资产、约束与验收目标
    E->>P: 预取全局态势摘要 graph_overview + 末尾附 PLANNER_MEMO.md（Nonce 围栏包裹）
    P->>DB: add_intent(自定 tool_budget 30~600, lane, host_lock, asset_ids)
    P-->>DB: 回复末尾 <planner_memo> 更新三段滚动备忘

    E->>W: 派发 Worker（工具预算主控 + 注入 briefs/ + 同资产换面提醒）
    loop 工具调用主循环
        W->>E: 调用前输出 1 句进展摘要 -> 更新探针 last_progress_note
        W->>W: PreToolUse 护栏 -> 执行 -> PostToolUse 审计与时间戳
        W->>DB: 实时写回 insert_assets / record_fact / report_finding
    end
    W->>DB: 轮末自动汇总 findings/facts/目录真实产物写入 briefs/asset_<id>.md

    P->>DB: 逐字核对目标硬指标与 confirmed 证据 -> prove_goal
    alt 全部目标达成
        P->>E: 正式结案 completePlannerTask
    else 仍有未达成目标
        P->>DB: 继续派发正交高价值意图或调 get_worker_trace 复盘
    end
```

## 3. 意图节点状态机（`exploration_nodes` · `kind='intent'`）

```mermaid
stateDiagram-v2
    [*] --> open: add_intent / 单目标开路种子
    open --> running: Engine.claimNext 领取
    running --> done: 正常完成 / 产出结论收口
    running --> exhausted: 达 tool_budget 预算或墙钟上限未完结
    running --> stopped: Planner kill_work（留墓碑）或取消
    running --> blocked: 审批阻塞 / 硬阻塞
    running --> open: 暂停恢复 / 强模型原地 escalate_work / 重启未产出孤儿回退
    running --> done: ReconcileZombieIntents 检测到已产出结论的孤儿
    exhausted --> open: ReopenIntent
    stopped --> open: ReopenIntent
    blocked --> open: ReopenIntent
    open --> paused: 人工或协调者连续失败暂停
    paused --> open: 恢复任务
    open --> deleted: 逻辑删除（记 delete_reason）
```

## 4. 核心源码地图

| 目录 / 文件 | 核心职责 | 关键入口符号 |
|---|---|---|
| `cmd/artex/` | 程序入口与版本注入（编译须携带 `-tags embedui`） | `main` |
| `server/server.go` | HTTP 路由、启动恢复、重启孤儿智能对账、停机优雅排空 | `New`, `Close`, `restoreTaskRuntimes` |
| `server/logsink.go`, `server/broadcast.go` | 实时日志与事件订阅广播（锁内同步关闭 + `StopDB` 2s 排空与可重绑） | `logSinkT.SetDB`, `logSinkT.StopDB`, `broadcaster` |
| `server/engine.go`, `server/engine_timeout.go` | 任务主循环、双车道领取、Host 互斥、纠偏/升档/止损、僵尸回收、动态续时原子硬顶 | `Run`, `StopAll`, `plannerLoop`, `workerLoop`, `claimNext`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| `server/supervisor_probe.go` | 零成本内存探针（实时追踪步数/预算/进展/异常）、WAF 冷却、无进展复查闹钟 | `intentTelemetry.observeWithSignals`, `RunningIntentTelemetryForPlanner` |
| `agent/request_limiter.go`, `server/pi_llm_proxy.go` | 跨 Go Agent 与 Pi Worker 统一 Profile 级 `max_concurrency` 信号量 + RPS/RPM 限流、429 冷却退避与故障转移 | `RequestLimiter.Configure`, `RequestLimiter.Acquire`, `piLLMProxy.acquireSlot` |
| `agent/compaction.go`, `server/task_llm.go` | 冷图后台快模型分批压缩（单轮 ≤6 块、单块 90s 超时） | `Compactor`, `fastFallbackProvider` |
| `server/dreamer.go`, `agent/dreamer.go` | 低频无工具后台拼图（6 类提案、UTF-8 安全截断、逐条原文引用校验） | `maybeTriggerDreamer`, `Dreamer.Reflect`, `validateDreamerProposal` |
| `db/migrations.go`, `server/orchestration.go` | 事务型启动一次性迁移框架（`pg_advisory_xact_lock` 原子提交/回滚）与 Agent/Tool 种子管理 | `DB.RunOnceMigration`, `Server.runOnceMigration`, `seedSRCPlannerTools` |
| `agent/goals.go` | 目标拆解与范围导入小工具（`parse_scope_targets` / `batch_import_scope`） | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| `agent/planner.go`, `agent/planner_policy.go`, `agent/planner_memo.go` | Planner 提示词（≤2,200 字符）、工具白名单、硬规则 Hook、三段滚动备忘与 `PARKED:` 唤醒 | `plannerDefaultTmpl`, `plannerToolNames`, `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| `agent/commander.go` | 全局态势分层视图、跨资产线索抽取、墓碑汇总、防幻觉写门禁 | `buildLayeredChainView`, `extractCrossAssetClues`, `classifyFactInitialState` |
| `agent/worker.go`, `agent/worker_pi.go`, `agent/worker_container.go`, `agent/budget.go` | Worker 双运行时、可选每任务轻量容器与 UDS 桥接、路径映射、工具次数预算主控与压缩检查点 | `Worker.execute`, `executeWithPi`, `TaskContainerManager`, `startPiBridgeServerWithSocket`, `IntentToolCallBudget` |
| `agent/advisory_lookup.go`, `agent/recon_tools.go` | 宿主机共享只读 CVE 版本区间检索、批量 HTTP 指纹探活入库与静态前端 JS 路由提取 | `NewCVELookupTool`, `BuildAdvisoryIndex`, `NewReconProbeTool`, `NewJSExtractTool` |
| `server/finding_verifier.go` | 异步两段式漏洞筛查（同源去重 + `verify_poc` + 6 步证伪 Agent）、`Reporter` 确认门禁与 `verifier_chain_hint`/`verifier_disproved` 回写 Planner | `EnqueueFindingVerification`, `fastScreenFinding`, `runSemanticFindingVerifier` |
| `agent/asset_brief.go` | 同资产跨轮 Markdown 简报（含目录产物清单）与第 2 轮起换面提醒 | `LoadAssetBrief`, `AppendAssetBrief`, `RenderAssetPivotDirective`, `RecordIntentAssetBriefs` |
| `agent/capture.go`, `agent/data_envelope.go` | 信号感知型活动摘要、单消息随机 Nonce 防注入围栏 | `smartToolSummary`, `newDataEnvelope` |
| `agent/tools.go`, `agent/tools_insert.go`, `agent/finding_dedup_hint.go` | 黑板与资产工具集、`get_worker_trace` 执行轨迹钻取、同源漏洞非阻塞软提醒 | `graphOverviewData`, `addIntent`, `addFinding`, `detectSameOriginFindingHint`, `insertAssets` |
| `evidence/verifier.go`, `traffic/` | 纯 Go 确定性验真器、跨身份响应比对、MITM 录包 | `Verifier.Verify`, `IdentityDiff` |
| `guard/`, `intercept/` | 目录与目标范围守卫、静态命令分析、模型 Judge 审查 | `Guard`, `Interceptor` |
| `db/` | PostgreSQL 表结构与探索图/资产/流量/配置存储 | `db/schema.sql`, `ExplorationStore`, `AssetStore` |
