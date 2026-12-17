# BTERX 当前系统架构（v2 · 独立验收 + 自定预算 + 退役 WORKPAD + 增强 Dreamer + Goals 小工具）

> **权威性声明**：本文件严格对应 `v2` 标签时刻的真实代码实现（`871269a`），每一项架构能力均标注真实源码位置；未实现能力不写入本文件。

## 1. 整体架构图

```mermaid
flowchart TD
    User["用户 / WebUI (Next.js embedui)"] --> API["HTTP Server & Manager<br/>server/server.go (重启孤儿智能对账) · server/manager.go"]
    API --> Goals["目标拆解 Goals<br/>轻量小工具 parse_scope_targets / batch_import_scope<br/>agent/goals.go"]
    Goals --> PG[("PostgreSQL 黑板<br/>精简工具集 · 已退役 WORKPAD 工具")]

    API --> Engine["任务引擎 Engine<br/>server/engine.go"]
    Engine --> QGate{"Quiet Gate + 探针直出<br/>last_progress_note / tool_budget<br/>server/supervisor_probe.go"}
    QGate -->|事件/闹钟/完成/验收驳回触发| Planner["Planner（统一任务指挥官）<br/>agent/planner.go · planner_policy.go · planner_memo.go"]
    Planner -->|add_intent(自定 tool_budget 30~600) / steer / kill / escalate| Engine
    Planner -->|极简三段备忘: 上轮要点/本轮动作/PARKED| Memo[("<taskDir>/PLANNER_MEMO.md")]
    Planner -->|request_goal_review 申请关任务| RevCoord["独立 Reviewer 结案调度<br/>单飞 + 证据水位防拉锯<br/>server/reviewer.go"]

    RevCoord -->|"全新隔离只读会话<br/>严禁执行命令或联网"| Reviewer["Reviewer 结案把关官<br/>agent/reviewer.go<br/>纯只读查黑板/资产覆盖/流量/轨迹<br/>排他裁决 prove_goal / reject_goal_review"]
    Reviewer -->|全部达标 -> completePlannerTask| Engine
    Reviewer -. 驳回含缺失证据 -> 唤醒 Planner .-> QGate

    Engine -->|"claimNext (双车道 + 同Host互斥 + WAF冷却)<br/>Planner 自定 tool_budget 或兜底 80/180/300/400"| Worker["Worker 执行池<br/>agent/worker.go"]
    Worker -->|默认原生模式| Pi["Pi RPC 子进程 + bterx-bridge.mjs<br/>实时UTC+8时钟戳<br/>agent/worker_pi.go"]
    Worker -. 显式回退 .-> Norma["内置 Norma 会话<br/>agent/worker.go"]

    Pi -->|本地 HTTP /llm/*| PiProxy["Go 本地 LLM Proxy<br/>并发闸门 + 429退避 + 配额故障转移<br/>server/pi_llm_proxy.go"]
    PiProxy --> LLM["上游 LLM API"]
    Planner --> LLM
    Reviewer --> LLM

    Pi -->|PreToolUse / PostToolUse 桥接| Guard["Guard + Intercept/Judge<br/>guard/ · intercept/"]
    Guard --> Tools["原生 Bash/Read/Write + 黑板/可选物料/KB 工具<br/>agent/tools.go · tools_insert.go · kb_query.go"]
    Tools --> PG
    Tools --> LocalFiles[("<taskDir>/briefs/asset_<id>.md<br/><taskDir>/i<id>/ (真实产物 + .tool-results/)")]
    Tools -. "全量录包(默认) 或 bterx-capture" .-> MITM["MITM 流量录制与归档<br/>traffic/"]

    PG -. "≥6新confirmed事实 & 10m冷却" .-> Dreamer["后台 Dreamer 增强拼图<br/>跨资产链/冲突/子域迁移/缺口诊断/卡点破局<br/>server/dreamer.go · agent/dreamer.go"]
    Dreamer -. "严格引用校验 -> dreamer_advice" .-> Engine

    PG -. "report_finding 触发" .-> Downstream["Reporter / Retester + 纯Go验真器<br/>evidence/verifier.go · traffic/identity_diff.go"]
```

## 2. 主循环时序图（`v2`：含独立 Reviewer 验收闭环）

```mermaid
sequenceDiagram
    participant U as 用户/API
    participant G as Goals (agent/goals.go)
    participant E as Engine (server/engine.go)
    participant P as Planner (agent/planner.go)
    participant W as Worker / Pi (agent/worker_pi.go)
    participant R as Reviewer 结案把关官 (agent/reviewer.go)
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
        W->>DB: 边发现边写 insert_assets / record_fact / report_finding
    end
    W->>DB: 轮末自动汇总 findings/facts/目录真实产物写入 briefs/asset_<id>.md

    P->>R: 认为目标达成准备关任务 -> request_goal_review(goal_id, evidence_id, extra_evidence_ids, summary)
    R->>DB: 全新纯只读会话核对目标原文、list_untested_assets 覆盖度、findings/trace/已录流量（严禁执行命令或发请求）
    alt 达标且结案合理
        R->>E: prove_goal -> 标记 met；若全部目标 met 则关闭任务
    else 未达标或过早关任务
        R->>P: reject_goal_review(reason, missing_evidence) -> 记录证据水位并唤醒 Planner 继续推进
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
| `server/server.go` | HTTP 路由、启动恢复、重启孤儿智能对账 | `restoreTaskRuntimes` (`ReconcileZombieIntents(t, 0)`) |
| `server/engine.go` | 任务主循环、双车道领取、Host 互斥、纠偏/升档/止损、僵尸回收 | `Run`, `plannerLoop`, `workerLoop`, `claimNext`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| `server/reviewer.go` & `agent/reviewer.go` | 独立结案把关官（纯只读硬白名单、单飞 + 证据水位防拉锯、排他裁决） | `Engine.RequestGoalReview`, `Worker.ReviewGoal`, `reviewerReadOnlyHooks`, `requestGoalReviewTool`, `rejectGoalReviewTool` |
| `server/supervisor_probe.go` | 零成本内存遥测、单行进展与工具预算透出、WAF 冷却、复查闹钟 | `intentTelemetry.observeWithSignals`, `setToolBudget`, `RunningIntentTelemetryForPlanner` |
| `server/pi_llm_proxy.go` | Pi 子进程本地 Go LLM 代理、并发闸门、429 退避、配额切换 | `llmConcurrencyGate`, `newPiLLMProxyHandler` |
| `server/dreamer.go` & `agent/dreamer.go` | 增强版后台无工具合成器（6 类提案 + 严格原文引用校验） | `maybeTriggerDreamer`, `buildDreamerSnapshotWithContext`, `Dreamer.Reflect` |
| `server/orchestration.go` | Agent/Tool/Prompt 种子与一次性迁移（V2 标志 `v10`/`v7` + `reviewer` 预置） | `seedSRCPlannerTools`, `reseedPlannerPrompt`, `reseedWorkerPrompt` |
| `agent/goals.go` | 目标拆解与轻量小工具（`parse_scope_targets` / `batch_import_scope`） | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| `agent/planner.go` & `agent/planner_policy.go` | Planner 提示词（≤2,200 字符）、工具白名单、硬规则 Hook | `plannerDefaultTmpl`, `plannerToolNames`, `plannerRoundPolicy` |
| `agent/planner_memo.go` | 零工具极简三段备忘 `<planner_memo>` 与 `PARKED:` 唤醒 | `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| `agent/commander.go` | L1 链路视图、跨资产线索、墓碑、`retract_fact`、资产备注 | `buildLayeredChainView`, `classifyFactInitialState`, `extractCrossAssetClues` |
| `agent/worker.go` & `agent/worker_pi.go` | Worker 双运行时、Pi 桥接扩展、工具次数预算收尾、实时时钟戳、压缩检查点 | `Worker.execute`, `executeWithPi`, `bterxPiBridgeJS`, `buildPiCheckpoint` |
| `agent/budget.go` | Planner 自定 `tool_budget`(30~600) + 兜底档(80/180/300/400) + 墙钟兜底 | `NormalizeToolBudget`, `ToolCallBudget`, `IntentToolCallBudget`, `IntentWallClockSafetyCeiling` |
| `agent/asset_brief.go` | 按资产跨轮 Markdown 简报（含真实目录产物）与第 2 轮起换面纪律 | `LoadAssetBrief`, `AppendAssetBrief`, `RenderAssetPivotDirective`, `RecordIntentAssetBriefs` |
| `agent/capture.go` | 执行轨迹记录与信号感知型智能摘要 | `smartToolResultSummary` |
| `agent/data_envelope.go` | 单消息随机 Nonce 围栏，防目标数据反注入 | `newDataEnvelope` |
| `agent/tools.go` & `agent/tools_insert.go` | 黑板与资产工具集（已退役 `WORKPAD` 工具；`prove_goal` 归属 Reviewer） | `graphOverviewData`, `addIntent`, `addFinding`, `insertAssets` |
| `evidence/verifier.go` & `traffic/` | 纯 Go 确定性验真器（归属下游 Reporter/Retester）、身份差异比对、MITM 录包 | `Verifier.Verify`, `IdentityDiff` |
| `guard/` & `intercept/` | 范围守卫、静态 Shell/Python 分析与模型 Judge 审查 | `Guard`, `Interceptor` |
| `db/` | PostgreSQL 表结构与探索/资产/流量/配置存储 | `db/schema.sql`, `ExplorationStore`, `AssetStore` |

## 5. 原仓库旧文档（`docs/`）与当前实现的差异清单

| 旧文档位置 | 旧文档描述 | `v2` 实际代码实现 |
|---|---|---|
| `docs/supervisor.md` | 称 Planner 使用 `triage_assets`、`update_playbook` 与 `get_worker_workpad` | 三者均已退场；改为极简三段 `<planner_memo>` + `last_progress_note` + `briefs/` |
| `docs/architecture.md` | 仍列 `chain_reviewer` 且无独立 `reviewer` 验收官 | `chain_reviewer` 已停用，由增强版 `Dreamer` 接替；新增独立 `reviewer` 验收官接管 `prove_goal` |
| `docs/worker-runtime-and-mechanisms.md` | 称默认关闭全量 MITM、`seed_first_intent` 无条件为 `true` | 默认全量 MITM（设置可切回按需）；多主机自动关闭 `seed_first_intent`；Pi 与 Norma 双运行时均保留 |
| `docs/model-constraints.md` | 称 Planner 直接 `prove_goal`、`record_fact` 一律直接写 `confirmed` | 独立 Reviewer 启用时 Planner 仅能 `request_goal_review`；缺证据高影响事实降级 `unverified` |
