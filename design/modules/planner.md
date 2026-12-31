# Planner 模块（统一任务指挥官）

## 1. 设计目的

作为单任务内唯一的战略调度大脑，统一负责全局态势研判、全并发无锁派单、自主分配工具预算、监控运行中 Worker、按需模型分级与原地升档、纠偏与止损、修订失实事实，以及核对实证后执行目标验收。

## 2. 输入与三层按需取数模型

每次唤醒 Planner 时，引擎先向其注入**全局态势摘要（`graph_overview`）**，需要更多细节时由 Planner 按三层结构逐级下钻，避免一次性塞入过多原文：

1. **第一层 · 全局态势摘要（引擎每轮自动预取，Nonce 围栏包裹）**：
   - `running_intents`：所有在跑 Worker 的实时状态快照（由 Go 内存探针提供，含已用步数 `tool_calls`、预算 `tool_budget`、最近工具 `last_tool`、近 5 步动作脉搏 `recent_steps`（单行 `≤60` 字含 `[ERR]` 标记）、最新一句进展 `last_progress_note`、距上次进展秒数 `since_last_progress_seconds`）；
   - `chain_view`（按资产分组的探索链路与已止损墓碑）、`surface_ledger`（紧凑按资产收口账本：`active`/`finding_hit`/`closed_negative`/`probed`，已收口主机 0 工具直读）、`finding_case_summary`（按 `finding_cases` 去重的独立根因数、危级分布与重复超额提醒）、`cross_asset_clues`（跨资产关联线索）、`recent_done_intents`（含 `worker_summary`）、`recent_facts`、`finding_list`、`identity_matrix`、`dreamer_leads`、`worker_slots`、`graph_seq` 增量游标，以及当工作台已配置内容时的只读 SRC 态势块（`BuildPlannerSRCWorkbenchSummary`：密封身份角色、加签器、细粒度覆盖率/阻塞项、未清理脏对象与待处理人工建议，空配置 0 字符损耗）。
2. **第二层 · 分类列表检索（按需调用）**：`list_facts`（在跑态每轮宽泛检索上限 12 次防重复查图风暴）、`list_findings`（不限）、`list_assets`、`list_untested_assets`、`list_goals`、`list_materials`、`get_worker_trace(intent_id [, q])`、`search_all_worker_traces`。
3. **第三层 · 原始详情钻取（定点拉取）**：`node_detail(id)`（单节点完整内容，不限次）、`get_worker_trace(intent_id, step_ids=[...])`（拉取运行中或已完成 Worker 指定步骤的完整原始输出，单次最多 5 步）。

**滚动备忘（`<taskDir>/PLANNER_MEMO.md`，≤1000 字符）**：
- 引擎每次唤醒 Planner 时，将该文件内容追加到**当轮发给模型的 `user` 消息末尾**（刻意不写入 `System Prompt`，保证系统提示词逐字节静态不变以命中大模型 KV Cache 降低延迟和成本）；
- Planner 在回复结尾附带 `<planner_memo>...</planner_memo>` 即可原地覆写备忘（不消耗工具调用），固定包含三段：`上轮要点` / `本轮动作` / `PARKED: <目标> | <路径> | <唤醒条件>`；无变化时省略或写 `UNCHANGED` 则保持原备忘不变。

## 3. 输出能力与权限分区

- **查看运行中 / 已完成 Worker（只读）**：
  - 被动实时概览：每轮自动随 `graph_overview.running_intents` 下发，无需调用工具；
  - 主动详情查看：`get_worker_trace(intent_id)` 查看任意运行中或已完成 Worker 的逐步动作摘要流，支持 `q` 关键字过滤与 `step_ids` 拉取完整原始输出。
- **执行控制（`execution_control`）**：
  - `add_intent`：每轮最多批量派发 4 条意图；默认按 `budget_tier` 分配墙钟与步数（`quick` 10m/80 步仅纯探活/复核、`standard` 20m/180 步常规默认、`deep` 40m/300 步深挖、`endgame` 60m/400 步终局），仅特调时显式传 `tool_budget`（`30~600` 次）；支持 `asset_ids`、`coverage_key` 与指定模型 Profile（结合 `graph_overview.llm_profiles[].reasoning_effort` 区分默认 `high` 档与 `max` 深度思考档）；全并发放开（无 `host_lock` / `resource_key` / `lane` 意图互斥锁，避免跨站或同站多模块假死锁）；
  - `steer_work`：向运行中的 Worker 注入纠偏提示（单意图冷却 2m，上限 3 次）；
  - `escalate_work`：先判因再动作——仅当握有明确正向原语且卡复杂推理链时，原地终止当前弱模型或 `high` 档 Worker，保留意图 ID 与工作目录真实产物，优先切至同家族 `max` 档或更强模型 Profile 并仅移交分层客观终端输出重新入队（环境/代理/缺前置或跑偏禁止升档，直接 `kill_work`；代码层拦截同 Profile/同模型同档原地升档，且单意图上限升档 1 次除非从 `blocked` 恢复）；
  - `kill_work`：中止环境受阻、跑偏或无效探索并写入墓碑（内置 `RefusalAuditGuard` 拦截一次误判未授权导致的拒答杀单）；同假说连续 2~3 条意图（含正常 `done`）无新原语时标 `PARKED` 换正交面。
- **证据修订（`evidence_revision`）**：`retract_fact`（将失实事实标记为 `disputed` / `retracted` 并追加不可覆盖的 `retraction_history` 审计记录）、`record_asset_note`。
- **目标验收（`goal_verification`）**：逐字核对目标硬指标（严重级别、数量、指定范围），结合 `list_findings` 核实本任务 `confirmed` 实证后，调用 `prove_goal` 完成验收。
- **一正一反双后台协同（`Dreamer` + `Challenger` 职责严密隔离）**：
  - **正向拼图官 `Dreamer`**（`agent/dreamer.go` + `server/dreamer.go`）：新增 ≥6 条 `confirmed` 事实且满 10m 冷却时触发，0 工具单轮只读，专注跨资产串联、跨子域迁移、高危链缺口诊断与活动线索补遗（已剔除与 Challenger 重叠的停滞换面与矛盾推翻），经逐条原文引用校验后通过 `dreamer_advice` 喂给 Planner；
  - **停滞盲点破局官 `Challenger`**（`agent/challenger.go` + `server/challenger.go`）：主条件连续 `≥3` 条结案意图无漏洞或高信号突破原语（冷却 `≥3` 结案）或兜底条件连续 `≥12` 条结案意图零新漏洞（独立 `≥10` 结案冷却且跳过显式目标全闭环任务）时异步单飞触发（限 8 步/210s/6 次只读，写库分离 10s 独立提交窗并联动父取消）：启动自动预取近 2 条停滞意图精简一手输出，只读返回附 `[只读配额已用 k/N]`，**硬门禁先调 `peek_intent_evidence`**再执行 `supersede_fact` 淘汰毒 Fact 或过宽 `dead_end`，配套 `challenge_fact` 轻复核并新开 1~2 条正交破局意图。

## 4. 唤醒条件与 Quiet Gate

- **Quiet Gate 静默过滤**：当在跑意图健康且无状态跃迁、异常或复查闹钟时，Go 引擎直接跳过本轮规划（0 Token）。
- **硬唤醒源**：首轮空队列、意图完成或耗尽、新漏洞入库（`report_finding`）、高置信探针异常（完全相同调用重复 ≥5 次，或预热 90s 后连续非瞬态错误 ≥5 次）、无进展复查闹钟 `progress_checkin`（快模型默认 15m / 强模型默认 25m / 或自定义 `check_in_minutes`）、后台 `dreamer_advice`、新事实命中 `PARKED:` 唤醒词、人工消息与心跳兜底。

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`plannerLoop`, `shouldSkipPlannerRound`)、`server/supervisor_probe.go`、`server/dreamer.go`、`server/challenger.go`、`agent/commander.go`、`agent/planner_memo.go`
- **下游**：`db.ExplorationStore`、`server/engine.go`（控制动作执行）、`agent/compaction.go`（冷图后台压缩）、`agent/worker.go`

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 默认提示词与系统拼装 | `agent/planner.go` | `plannerDefaultTmpl`, `plannerSystem`, `Plan` |
| 工具白名单与权限分区 | `agent/planner_policy.go` | `plannerToolNames`, `PlannerToolAuthority`, `plannerToolAllowed`, `plannerRoundPolicy` |
| 运行中/历史 Worker 轨迹查看 | `agent/tools.go`, `server/supervisor_probe.go` | `get_worker_trace`, `RunningIntentTelemetryForPlanner` |
| 目标验收与自主预算校验 | `agent/tools.go`, `agent/budget.go` | `proveGoal`, `addIntent`, `NormalizeToolBudget`, `MinToolBudget`, `MaxToolBudget` |
| 三段滚动备忘与 PARKED 唤醒 / 可选 Working Document（Phase 1） | `agent/planner_memo.go`, `agent/working_doc.go`, `db/working_doc.go` | `plannerMemoMaxRunes`(1000), `LoadPlannerMemo`, `PersistPlannerMemoFromReply`, `RenderWorkingDocumentContext`, `PatchWorkingDocument`, `UpdateWorkingDocToolName` |
| 全局态势摘要、资产账本与去重 KPI | `agent/commander.go`, `agent/tools.go`, `db/finding_cases.go` | `buildLayeredChainView`, `buildSurfaceLedger`, `TaskFindingCaseSummary`, `extractCrossAssetClues`, `graphOverviewData` |
| 提示词紧凑预算守卫 | `agent/src_planner_funnel_test.go` | `TestSRCPlannerUnifiedContractAndNoTodoWrite`（限制 ≤2,200 字符） |

## 7. 关联约束

- **关联不变量**：`INV-001`、`INV-002`、`INV-003`、`INV-004`、`INV-008`、`INV-010`、`INV-012`
