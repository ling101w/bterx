# Scheduler & Engine 模块（调度引擎、探针、独立 Reviewer 协调与 Pi LLM 代理）

## 1. 设计目的

驱动单个任务的完整生命周期：协调 Planner 唤醒节流、多 Worker 并发领取、双车道同 Host 互斥、WAF 冷却避让、零成本运行期遥测、**独立 Reviewer 单飞验收调度**、协调者容错暂停、僵尸意图回收，以及 Pi 子进程上游 LLM 请求的并发闸门与故障转移。

## 2. 输入与事件源

- 外部控制：任务创建/暂停/恢复/删除、人工消息、任务截止时间（`deadlineCoordinator`）
- 内部运行事件：`Task.enqueueRuntimeTrigger`（带稳定键窗口幂等去重）
- Worker 活动流：`emitActivity` → 同步喂给 `intentTelemetry.observeWithSignals`
- 独立验收闭环：Planner 发起 `request_goal_review` → `Engine.RequestGoalReview` → Reviewer 裁决回流 `Task.NotifyGoalReviewResult`

## 3. 核心调度机制（`v2`）

1. **双车道领取（`Engine.claimNext`）**：
   - `lane="recon"`：默认不加 Host 锁，可跨主机并行铺开；
   - `lane="deep"`：默认 `host_lock=true`，自动从 `target_host` / `asset_ids` / `summary` 解析锁定全部关联主机/源站 IP，防同主机多路撞车互踢登录态或重复报洞。
   - **WAF 冷却避让**：单主机连续命中 ≥3 次 429/WAF 信号时，自动触发 5 分钟 Host 级冷却，`claimNext` 暂避该主机。
2. **智能首轮种子开关**：单目标任务默认 `seed_first_intent=true`；检测到 ≥2 个不同主机/域名的多资产清单时自动关闭，交由 Planner 首轮直接并行拆多车道。
3. **零成本探针与无策略复查闹钟（`server/supervisor_probe.go`）**：
   - 实时跟踪 `toolCalls` / `toolBudget`（同步自 Planner 自定预算或兜底档 `80/180/300/400`）/ `lastTool` / `lastProgressNote`（自动忽略 `[Escalation]`/`[Watchdog]` 等系统前缀）/ `sinceLastProgress` / `consecutiveErrors` / `repeatedToolCalls`；
   - 仅在确定性异常（完全相同调用重复 ≥5 次，或预热 90s 后连续非瞬态错误 ≥5 次）或无进展闹钟到点（未锁强模型 15m / 已锁强模型 25m / 或自定义 `check_in_minutes`）时唤醒 Planner，运行时不替 Planner 拍板策略。
4. **控制动作（`SteerWorkByPlanner` / `EscalateWork` / `KillWork`）**：
   - `steer_work` 带 2m 冷却与单意图 3 次硬上限；
   - `escalate_work` 原地终止弱模型、保留意图 ID 与工作目录文件，切换目标 `pinned_profile_id` 强模型并标记 `_handoff.terminal_only=true` 重新入队（`v2` 不再注入弱模型 `WORKPAD`）；
   - `kill_work` 中止运行并记录墓碑，防止原地重派死路。
5. **独立 Reviewer 纯只读结案单飞调度与证据水位防拉锯（`server/reviewer.go` · `v2` 新增）**：
   - 仅在 Planner 宣布达成目标准备关闭任务（调用 `request_goal_review`）时触发；`Engine.RequestGoalReview` 通过 `goalReviews sync.Map` 按目标单飞去重；
   - **证据水位防拉锯（`goalReviewTracks`）**：驳回后记录当前黑板已确认事实+漏洞总数，若 Planner 未新增任何确认证据就立刻重复提审，直接在 Go 层拒回（0 Token）；复审达到 ≥2 次时提示 Reviewer 聚焦硬性未达标项避免细枝末节拉锯；
   - 异步拉起进程内纯只读隔离会话 `Worker.ReviewGoal`（默认最多 16 步、4 分钟超时，零 Bash/联网/`verify_poc`）；
   - 若 Reviewer 调用 `prove_goal` 使目标变为 `met` 且全任务所有目标均已 `met`，调用 `completePlannerTask` 正式关闭任务；
   - 若 Reviewer 调用 `reject_goal_review`，通过 `Task.NotifyGoalReviewResult` 附带缺口与未测方向立即唤醒 Planner 继续推进。
6. **重启与运行期孤儿/僵尸意图智能对账**：
   - 运行期：`reconcileZombieIntentsThrottled` 定期调用 `ReconcileZombieIntents` 对账僵尸 `running` 意图；
   - 服务重启：`server/server.go` 先调用 `s.engine.ReconcileZombieIntents(t, 0)`（已产出结论/事实的孤儿直接收口为 `done` 避免重跑，未产出的回退 `open` 并写审计记录），再保留 `ResetRunningIntents()` 作为时钟偏移兜底。
7. **Pi Go 本地 LLM 代理（`server/pi_llm_proxy.go`）**：
   - 按 `baseURL + apiKey hash` 维护进程级并发闸门（默认 3 并发，`ARTEX_LLM_MAX_CONCURRENCY` 可调）；
   - 流开始前遇 429/4055 自动抖动退避重试（最多 4 次）并给同源兄弟 Worker 打 1.5s 自适应冷却；
   - 遇配额耗尽自动按 `llmpool` 切备用 Profile 并重写上游请求 `model`。

## 4. 上下游依赖关系

- **上游**：`server/server.go`、`server/manager.go`、`server/orchestration.go`、`llmpool/`
- **下游**：`agent/planner.go`、`agent/worker.go`、`agent/worker_pi.go`、`agent/reviewer.go`、`db.ExplorationStore`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 任务主循环、领取与控制动作 | `server/engine.go` | `Run`, `plannerLoop`, `workerLoop`, `claimNext`, `runIntent`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| 独立 Reviewer 单飞验收调度（`v2`） | `server/reviewer.go`, `server/manager.go` | `Engine.RequestGoalReview`, `Task.NotifyGoalReviewResult`, `goalReviews` |
| 启动孤儿智能对账 | `server/server.go` | `restoreTaskRuntimes` (`ReconcileZombieIntents(t, 0)`) |
| 零成本探针与遥测快照 | `server/supervisor_probe.go` | `intentTelemetry`, `observeWithSignals`, `setToolBudget`, `RunningIntentTelemetryForPlanner`, `isWAFOrRateLimitSignal` |
| Pi 本地 LLM 并发闸门与重试 | `server/pi_llm_proxy.go` | `llmConcurrencyGate`, `newPiLLMProxyHandler` |
| Agent/Tool 种子与 V2 迁移 | `server/orchestration.go` | `src_planner_funnel_v10`, `planner_prompt_src_commander_v10`, `worker_prompt_compact_v7`, `reviewer` 预置 |
| 通用重试与看门狗 | `server/llmretry.go`, `server/watchdog.go` | `Watchdog` |

## 6. 关联约束与决策

- **关联不变量**：`INV-002`、`INV-003`、`INV-007`、`INV-010`、`INV-011`、`INV-012`
- **关联决策**：[ADR-001](../decisions/ADR-001.md)、[ADR-002](../decisions/ADR-002.md)、[ADR-004](../decisions/ADR-004.md)、[ADR-005](../decisions/ADR-005.md)

## 7. 当前已知问题（`v2`）

- 证据水位防拉锯保护已落库（无新增确认证据直接拦截重复提审），实际 SRC 场景下的驳回率与拦截偷懒早停效果待 [EXP-002](../experiments/EXP-002-v1-vs-v2.md) 实测观察。
- `TestFindingWorkflowAutoHintToPlannerAndSetting` 仍存在历史遗留失败（与本次改造无关）。
