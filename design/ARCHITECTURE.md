# BTERX 当前系统架构（v1 · 借鉴 Ncode 6 项改造后）

> **权威性声明**：本文件严格对应 `v1` 标签时刻的真实代码实现（基于 `baseline` 叠加 Ncode 6 项改造），每一项架构能力均标注真实源码位置；未实现能力不写入本文件。

## 1. 整体架构图

```mermaid
flowchart TD
    User["用户 / WebUI (Next.js embedui)"] --> API["HTTP Server & Manager<br/>server/server.go (重启孤儿智能对账) · server/manager.go"]
    API --> Goals["目标拆解 + ≥15主机 Go 预入库<br/>agent/goals.go"]
    Goals --> PG[("PostgreSQL 黑板<br/>5高频工具Schema精简 -40.2%")]

    API --> Engine["任务引擎 Engine<br/>server/engine.go"]
    Engine --> QGate{"Quiet Gate + 探针直出<br/>last_progress_note / tool_budget<br/>server/supervisor_probe.go"}
    QGate -->|事件/闹钟/完成触发| Planner["Planner（统一任务指挥官）<br/>agent/planner.go · planner_policy.go · planner_memo.go"]
    Planner -->|add_intent / steer / kill / escalate / prove_goal| Engine
    Planner -->|零工具滚动备忘| Memo[("<taskDir>/PLANNER_MEMO.md")]

    Engine -->|"claimNext (双车道 + 同Host互斥 + WAF冷却)<br/>工具次数主控 60/120/200/260 + 宽限收尾"| Worker["Worker 执行池<br/>agent/worker.go"]
    Worker -->|默认原生模式| Pi["Pi RPC 子进程 + bterx-bridge.mjs<br/>实时UTC+8时钟戳<br/>agent/worker_pi.go"]
    Worker -. 显式回退 .-> Norma["内置 Norma 会话<br/>agent/worker.go"]

    Pi -->|本地 HTTP /llm/*| PiProxy["Go 本地 LLM Proxy<br/>并发闸门 + 429退避 + 配额故障转移<br/>server/pi_llm_proxy.go"]
    PiProxy --> LLM["上游 LLM API"]
    Planner --> LLM

    Pi -->|PreToolUse / PostToolUse 桥接| Guard["Guard + Intercept/Judge<br/>guard/ · intercept/"]
    Guard --> Tools["原生 Bash/Read/Write + 黑板/物料/KB 工具<br/>agent/tools.go · tools_insert.go · kb_query.go"]
    Tools --> PG
    Tools --> LocalFiles[("<taskDir>/i<id>/WORKPAD.json<br/><taskDir>/briefs/asset_<id>.md<br/>.tool-results/")]
    Tools -. "全量录包(默认) 或 bterx-capture" .-> MITM["MITM 流量录制与归档<br/>traffic/"]

    PG -. "≥6新confirmed事实 & 10m冷却" .-> Dreamer["后台 Dreamer 拼图<br/>server/dreamer.go · agent/dreamer.go"]
    Dreamer -. "引用校验通过 -> dreamer_advice" .-> Engine

    PG -. "report_finding 触发" .-> Downstream["Reporter / Retester + 纯Go验真器<br/>evidence/verifier.go · traffic/identity_diff.go"]
```

## 2. 主循环时序图（`v1` 时刻）

```mermaid
sequenceDiagram
    participant U as 用户/API
    participant E as Engine (server/engine.go)
    participant P as Planner (agent/planner.go)
    participant W as Worker / Pi (agent/worker_pi.go)
    participant DB as PG 黑板 & 磁盘

    U->>E: 创建任务（智能判定 seed_first_intent；≥15主机预入资产）
    E->>P: 预取 L1 graph_overview + PLANNER_MEMO.md（Nonce 围栏包裹）
    P->>DB: add_intent(批量≤4, budget_tier, lane, host_lock, asset_ids)
    P-->>DB: 回复末尾 <planner_memo> 原子更新 PLANNER_MEMO.md（0工具调用）

    E->>E: claimNext 校验同 Host 互斥锁与 WAF 冷却
    E->>W: 启动 Worker（注入工具次数预算 + 同资产 briefs/ + ≥第2轮换面纪律）
    loop 工具调用主循环（受 tool_budget 主控）
        W->>E: 输出 1 句进展摘要 -> 更新 telemetry.lastProgressNote
        W->>W: tool_call -> PreToolUse (guard/intercept/steer)
        W->>W: 执行工具 -> PostToolUse 审计 + 追加 ⏱ 现在(UTC+8) HH:MM
        W->>DB: 边发现边写 insert_assets / record_fact / report_finding / update_workpad
        Note over W: 达 tool_budget -> live steer 收尾提醒；耗尽 grace -> ReasonMaxTurns 干净中止
    end
    W->>DB: 轮末自动汇总 facts/findings/WORKPAD 写入 briefs/asset_<id>.md
    E->>E: 结算意图状态（done / exhausted / stopped）并按 Quiet Gate 决定是否唤醒 Planner
```

## 3. 意图节点状态机（`exploration_nodes` · `kind='intent'`）

```mermaid
stateDiagram-v2
    [*] --> open: add_intent / seed
    open --> running: Engine.claimNext 领取
    running --> done: 正常完成 / 产出结论收口
    running --> exhausted: 达工具次数预算或墙钟安全上限未完结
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

> 源码约束：`db/schema.sql:217` `ck_node_state` 限定 intent 状态集合为 `open | running | paused | done | blocked | exhausted | stopped | deleted`；服务重启时 `server/server.go:343` 先调用 `s.engine.ReconcileZombieIntents(t, 0)` 对账（已产出收口 `done`、未产出回退 `open`），再保留 `ResetRunningIntents()` 作时钟偏移兜底。

## 4. 核心包与源码地图（`v1`）

| 目录 / 文件 | 核心职责 | 关键入口符号 |
|---|---|---|
| `cmd/artex/` | 入口与版本注入（构建须加 `-tags embedui`） | `main` |
| `server/server.go` | HTTP 路由、启动恢复、重启孤儿智能对账 | `restoreTaskRuntimes` (`ReconcileZombieIntents(t, 0)`) |
| `server/engine.go` | 任务主循环、双车道领取、Host 互斥、纠偏/升档/止损、僵尸回收 | `Run`, `plannerLoop`, `workerLoop`, `claimNext`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| `server/supervisor_probe.go` | 零成本内存遥测、单行进展与工具预算透出、WAF 冷却检测、复查闹钟 | `intentTelemetry.observeWithSignals`, `setToolBudget`, `RunningIntentTelemetryForPlanner` |
| `server/pi_llm_proxy.go` | Pi 子进程本地 Go LLM 代理、并发闸门、429 透明退避、配额切换 | `llmConcurrencyGate`, `newPiLLMProxyHandler` |
| `server/dreamer.go` & `agent/dreamer.go` | 后台无工具跨资产拼图与原文引用校验 | `maybeTriggerDreamer`, `VerifyDreamerProposal` |
| `server/orchestration.go` | Agent/Tool/Prompt 种子与一次性迁移（V1 标志 `v8`/`v6`） | `seedSRCPlannerTools`, `reseedPlannerPrompt`, `reseedWorkerPrompt` |
| `agent/planner.go` & `agent/planner_policy.go` | Planner 提示词（≤2,200 字符）、工具白名单、硬规则 Hook | `plannerDefaultTmpl`, `plannerToolNames`, `plannerRoundPolicy` |
| `agent/planner_memo.go` | 零工具滚动备忘 `<planner_memo>` 解析、持久化与 `PARKED:` 唤醒 | `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| `agent/commander.go` | L1 链路视图、跨资产线索、墓碑、`retract_fact`、资产备注 | `buildLayeredChainView`, `classifyFactInitialState`, `extractCrossAssetClues` |
| `agent/worker.go` & `agent/worker_pi.go` | Worker 装配、Pi RPC 桥接扩展、工具次数预算收尾、实时时钟戳、压缩检查点 | `Worker.execute`, `executeWithPi`, `bterxPiBridgeJS`, `buildPiCheckpoint` |
| `agent/budget.go` | 工具调用次数主预算（60/120/200/260 + 宽限）、墙钟安全上限与车道规范化 | `ToolCallBudget`, `IntentToolCallBudget`, `IntentWallClockSafetyCeiling`, `ToolBudgetWrapUpMessage` |
| `agent/asset_brief.go` | 按资产跨轮 Markdown 简报与第 2 轮起换面纪律 | `LoadAssetBrief`, `AppendAssetBrief`, `CountPriorAssetRounds`, `RenderAssetPivotDirective`, `RecordIntentAssetBriefs` |
| `agent/workpad.go` | 单意图 6KB 战术黑板 `WORKPAD.json` 与清爽换班接力 | `LoadWorkpad`, `WorkpadDigest`, `RecordWorkpadSteer` |
| `agent/capture.go` | 执行轨迹记录与信号感知型智能摘要 | `smartToolResultSummary` |
| `agent/data_envelope.go` | 单消息随机 Nonce 围栏，防目标数据反注入提示词 | `newDataEnvelope` |
| `agent/tools.go` & `agent/tools_insert.go` | 黑板与资产工具集（5 重型工具 PG 精简至 7,949 字节，-40.2%） | `graphOverviewData`, `addIntent`, `addFinding`, `insertAssets` |
| `agent/goals.go` | 目标拆解、操作约束提取与 ≥15 主机自动 Go 预入库 | `DecomposeGoals` |
| `evidence/verifier.go` & `traffic/` | 纯 Go 确定性验真器、身份差异比对、MITM 录包与归档 | `Verifier.Verify`, `IdentityDiff` |
| `guard/` & `intercept/` | 范围守卫、静态 Shell/Python 分析与模型 Judge 审查 | `Guard`, `Interceptor` |
| `db/` | PostgreSQL 表结构与探索/资产/流量/配置存储 | `db/schema.sql`, `ExplorationStore`, `AssetStore` |

## 5. 原仓库旧文档（`docs/`）与当前实现的差异清单

| 旧文档位置 | 旧文档描述 | `v1` 实际代码实现 | 漂移来源 |
|---|---|---|---|
| `docs/supervisor.md` | 称 Planner 使用 `triage_assets` 做 S/A/B/C 评级并维护 `unscored_inbox` | `triage_assets` 与 `unscored_inbox` 已退场并从白名单/工具绑定移除 | `2bc964a` |
| `docs/supervisor.md` & `docs/model-constraints.md` | 称 Planner 使用 `update_playbook` 维护 `PLAYBOOK.json` | `update_playbook` 已解绑，改为零工具 `<planner_memo>`（`PLANNER_MEMO.md`） | `0efa4be` |
| `docs/architecture.md` | 13 Agent 表仍列出 `chain_reviewer` 周期复盘 | `chain_reviewer` 已停用，由后台无工具 `Dreamer` 接替 | `3f3a338` |
| `docs/worker-runtime-and-mechanisms.md` | 称 MITM 默认关闭、`seed_first_intent` 无条件默认 `true` | 默认全量 MITM（设置 `worker_full_mitm_capture` 可切回按需）；多主机自动关闭 `seed_first_intent` | `68c82e8`、`ff275bb` |
| `docs/model-constraints.md` | 称 `record_fact` 一律直接写 `confirmed`，白名单未列 `escalate_work`/`list_materials` | 缺证据的高影响/`observed` 事实会被降级 `unverified`；白名单已更新 | `916c55a`、`68c82e8` |
