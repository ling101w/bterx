# Planner 模块（统一任务指挥官 / Task Commander）

## 1. 设计目的

作为单任务内唯一战略大脑，统一负责态势研判、双车道派单、主动模型分级与原地升档、克制纠偏/止损、证据撤回修订及目标验收，消除“Planner + Supervisor 双头指挥”的冲突与上下文重复开销。

## 2. 输入

- 预取的 L1 `graph_overview`（包裹在 Nonce 围栏内），包含：
  - `running_intents`（含 `tool_calls`、`tool_budget`、`last_tool`、`last_progress_note`、`since_last_progress_seconds`、`workpad_digest`）
  - `chain_view`（分层链路 + 墓碑）、`cross_asset_clues`、`recent_done_intents`（含 `worker_summary` + `workpad_digest`）、`recent_facts`、`finding_list`、`identity_matrix`、`dreamer_leads`、`worker_slots`
- 触发原因（完成事件、发现事件、探针异常、无进展复查闹钟 `progress_checkin`、Dreamer 建议 `dreamer_advice`、`PARKED:` 条件命中唤醒、心跳兜底）
- 滚动备忘 `<taskDir>/PLANNER_MEMO.md`（追加在用户轮尾部）

## 3. 输出

- **执行控制（`execution_control`）**：`add_intent`（每轮最多批量 4 条）、`steer_work`（冷却 2m，每意图上限 3 次）、`escalate_work`（原地换强模型接力）、`kill_work`（止损留墓碑）
- **证据修订（`evidence_revision`）**：`retract_fact`（追加 `retraction_history`，默认不级联停下游）、`record_asset_note`
- **目标验收（`goal_verification`）**：`prove_goal`（校验本任务 `confirmed` 证据）、`goal_met`（默认解绑）
- **其他**：`planner_decision`（缺前置挂起说明）、`extend_task_deadline`（临近截止有限续时）、回复末尾可选 `<planner_memo>...</planner_memo>`（零工具调用覆写 ≤600 字）

## 4. 唤醒条件与 Quiet Gate

- **由 Go 引擎过滤（Quiet Gate）**：在跑意图健康且无状态跃迁事件/异常/闹钟时跳过本轮规划（0 Token）。
- **硬唤醒源**：首轮无意图、意图完成/耗尽、新漏洞 `report_finding`、高置信探针异常（重复调用 ≥5 次或连续非瞬态错误 ≥5 次）、`progress_checkin` 闹钟（快模型默认 15m / 已升档强模型默认 25m / 或自定义 `check_in_minutes`）、`dreamer_advice`、新事实命中 `PARKED:` 唤醒词、人工提示/心跳兜底。

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`plannerLoop`, `shouldSkipPlannerRound`)、`server/supervisor_probe.go`、`server/dreamer.go`、`agent/commander.go`、`agent/planner_memo.go`
- **下游**：`db.ExplorationStore`、`server/engine.go`（`SteerWorkByPlanner` / `KillWork` / `EscalateWork`）、`agent/worker.go`

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 默认提示词与系统拼装 | `agent/planner.go` | `plannerDefaultTmpl`, `plannerSystem`, `Plan` |
| 工具硬白名单与权限分离 | `agent/planner_policy.go` | `plannerToolNames`, `PlannerToolAuthority`, `plannerToolAllowed`, `plannerRoundPolicy` |
| 零工具滚动备忘与 PARKED 唤醒 | `agent/planner_memo.go` | `PersistPlannerMemoFromReply`, `ParseMemoParkedEntries`, `MatchTaskParkedConditions` |
| L1 视图与跨资产线索 | `agent/commander.go`, `agent/tools.go` | `buildLayeredChainView`, `extractCrossAssetClues`, `graphOverviewData` |
| 提示词紧凑预算守卫 | `agent/src_planner_funnel_test.go` | `TestSRCPlannerUnifiedContractAndNoTodoWrite`（限制 ≤2,200 字符） |

## 7. 关联约束与决策

- **关联不变量**：`INV-001`、`INV-002`、`INV-004`、`INV-008`、`INV-010`、`INV-012`
- **关联决策**：[ADR-001](../decisions/ADR-001.md)、[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)

## 8. 当前已知问题与待观测点（`v1`）

- `running_intents` 已透出 `last_progress_note` 与 `tool_calls`/`tool_budget`，`add_intent` 描述+Schema 已从 4,841B 压缩至 2,309B；实际长任务中 `get_worker_trace` 翻图次数是否显著下降待 `EXP-001` 实测验证。
