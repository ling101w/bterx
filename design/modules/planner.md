# Planner 模块（统一任务指挥官 / Task Commander）

## 1. 设计目的

作为单任务内唯一战略大脑，统一负责态势研判、双车道派单、**自主分配工具预算**、主动模型分级与原地升档、克制纠偏/止损、证据撤回修订与目标验收（`v2.2` 经真实长跑验证后退役实验性独立 Reviewer，将 `prove_goal` 交回 Planner），消除“双头指挥”与多余把关层的框架损耗。

## 2. 输入

- 预取的 L1 `graph_overview`（包裹在 Nonce 围栏内），包含：
  - `running_intents`（含 `tool_calls`、`tool_budget`、`last_tool`、`last_progress_note`、`since_last_progress_seconds`；`v2` 已移除 `workpad_digest` 冗余字段）
  - `chain_view`（分层链路 + 墓碑）、`cross_asset_clues`、`recent_done_intents`（含 `worker_summary`）、`recent_facts`、`finding_list`、`identity_matrix`、`dreamer_leads`、`worker_slots`
- 触发原因（完成事件、发现事件、探针异常、无进展复查闹钟 `progress_checkin`、Dreamer 建议 `dreamer_advice`、`PARKED:` 条件命中唤醒、心跳兜底）
- 极简三段滚动备忘 `<taskDir>/PLANNER_MEMO.md`（追加在用户轮尾部，≤600 字符）

## 3. 输出

- **执行控制（`execution_control`）**：
  - `add_intent`（每轮最多批量 4 条；`v2` 开放 `tool_budget` 整数参数，允许 Planner 在 `30~600` 次间按任务复杂度自主分配，未填则按类型/车道兜底 `quick 80 / standard 180 / deep 300 / endgame 400`）
  - `steer_work`（冷却 2m，每意图上限 3 次）
  - `escalate_work`（原地换强模型接力，仅移交分层客观终端输出与目录真实文件，不再移交弱模型 `WORKPAD`）
  - `kill_work`（止损留墓碑）
- **证据修订（`evidence_revision`）**：`retract_fact`（追加 `retraction_history`，默认不级联停下游）、`record_asset_note`
- **目标验收（`goal_verification` · `v2.2`）**：
  - 逐字核对目标硬指标（严重级别、数量、指定范围）并结合 `list_findings` 核实本任务 `confirmed` 证据（禁拿低危或同源重复凑数）后，直接调用 `prove_goal` 验收（原 `v2` 实验性独立 Reviewer 已按 [ADR-006](../decisions/ADR-006.md) 退役）。
- **其他**：`planner_decision`（缺前置挂起说明）、`extend_task_deadline`（临近截止有限续时）、回复末尾可选 `<planner_memo>...</planner_memo>`（零工具调用覆写 ≤600 字符，固定极简三段：`上轮要点 / 本轮动作 / PARKED:`）

## 4. 唤醒条件与 Quiet Gate

- **由 Go 引擎过滤（Quiet Gate）**：在跑意图健康且无状态跃迁事件/异常/闹钟时跳过本轮规划（0 Token）。
- **硬唤醒源**：首轮无意图、意图完成/耗尽、新漏洞 `report_finding`、高置信探针异常（重复调用 ≥5 次或连续非瞬态错误 ≥5 次）、`progress_checkin` 闹钟（快模型默认 15m / 已升档强模型默认 25m / 或自定义 `check_in_minutes`）、`dreamer_advice`（6 类建议）、新事实命中 `PARKED:` 唤醒词、人工提示/心跳兜底。

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`plannerLoop`, `shouldSkipPlannerRound`)、`server/supervisor_probe.go`、`server/dreamer.go`、`agent/commander.go`、`agent/planner_memo.go`
- **下游**：`db.ExplorationStore`、`server/engine.go`（`SteerWorkByPlanner` / `KillWork` / `EscalateWork`）、`agent/compaction.go`（快模型后台冷图压缩）、`agent/worker.go`

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 默认提示词与系统拼装 | `agent/planner.go` | `plannerDefaultTmpl`, `plannerSystem`, `Plan`, `SetRequestGoalReview` |
| 工具硬白名单与权限分离 | `agent/planner_policy.go` | `plannerToolNames`, `PlannerToolAuthority`, `plannerToolAllowed`, `plannerRoundPolicy` |
| 目标直接验收 | `agent/tools.go` | `proveGoal` |
| 自主 `tool_budget` 参数与校验 | `agent/tools.go`, `agent/budget.go` | `addIntent`, `NormalizeToolBudget`, `MinToolBudget`, `MaxToolBudget` |
| 零工具三段滚动备忘与 PARKED 唤醒 | `agent/planner_memo.go` | `plannerMemoMaxRunes`(600), `PersistPlannerMemoFromReply`, `ParseMemoParkedEntries`, `MatchTaskParkedConditions` |
| L1 视图与跨资产线索 | `agent/commander.go`, `agent/tools.go` | `buildLayeredChainView`, `extractCrossAssetClues`, `graphOverviewData` |
| 提示词紧凑预算守卫 | `agent/src_planner_funnel_test.go` | `TestSRCPlannerUnifiedContractAndNoTodoWrite`（限制 ≤2,200 字符） |

## 7. 关联约束与决策

- **关联不变量**：`INV-001`、`INV-002`、`INV-003`、`INV-004`、`INV-008`、`INV-010`、`INV-012`
- **关联决策**：[ADR-001](../decisions/ADR-001.md)、[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)、[ADR-005](../decisions/ADR-005.md)、[ADR-006](../decisions/ADR-006.md)

## 8. 当前已知问题与待观测点（`v2.2`）

- 15 小时真实长跑已证实 Planner 100% 自主填写 `tool_budget`（30~300）且 144/144 正常收尾、`PLANNER_MEMO.md` 极简三段清晰；`v2.2` 新增的“禁止按主机别名派发同源刷洞”纪律的实效待下一轮长跑验证。
