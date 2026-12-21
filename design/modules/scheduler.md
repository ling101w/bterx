# Scheduler & Engine 模块（调度引擎、探针、后台压缩/Dreamer 与 Pi LLM 代理）

## 1. 设计目的

驱动单个任务的完整生命周期：协调 Planner 唤醒节流、多 Worker 并发领取、双车道同 Host 互斥、WAF 冷却避让、零成本运行期遥测、协调者容错暂停、僵尸意图回收、后台冷图分批压缩与 Dreamer 合成，以及 Pi 子进程上游 LLM 请求的并发闸门与故障转移。

## 2. 输入与事件源

- 外部控制：任务创建/暂停/恢复/删除、人工消息、任务截止时间（`deadlineCoordinator`）
- 内部运行事件：`Task.enqueueRuntimeTrigger`（带稳定键窗口幂等去重）
- Worker 活动流：`emitActivity` → 同步喂给 `intentTelemetry.observeWithSignals`

## 3. 核心调度机制（`v2`）

1. **双车道领取（`Engine.claimNext`）**：
   - `lane="recon"`：默认不加 Host 锁，可跨主机并行铺开；
   - `lane="deep"`：默认 `host_lock=true`，自动从 `target_host` / `asset_ids` / `summary` 解析锁定全部关联主机/源站 IP，防同主机多路撞车互踢登录态或重复报洞。
   - **WAF 冷却避让**：单主机连续命中 ≥3 次 429/WAF 信号时，自动触发 5 分钟 Host 级冷却，`claimNext` 暂避该主机。
2. **智能首轮种子开关与短天花板（`v2.5`）**：单目标任务默认 `seed_first_intent=true`，但种子意图显式绑定 `seed=true`、`tool_budget=100`、`run_seconds=900`（15m 硬墙钟上限）且禁止自动续租（`0` 次），避免单路死磕 40~60 分钟；检测到 ≥2 个不同主机/域名的多资产清单时自动关闭，交由 Planner 首轮直接并行拆多车道。
3. **零成本探针、无策略复查闹钟与分级续租上限（`server/supervisor_probe.go` + `server/watchdog.go` · `v2.5`）**：
   - 实时跟踪 `toolCalls` / `toolBudget`（同步自 Planner 自定预算或兜底档 `80/180/300/400`）/ `lastTool` / `lastProgressNote`（自动忽略 `[Escalation]`/`[Watchdog]` 等系统前缀）/ `sinceLastProgress` / `consecutiveErrors` / `repeatedToolCalls`；
   - 仅在确定性异常（完全相同调用重复 ≥5 次，或预热 90s 后连续非瞬态错误 ≥5 次）或无进展闹钟到点（未锁强模型 15m / 已锁强模型 25m / 或自定义 `check_in_minutes`）时唤醒 Planner，并在闹钟提示中允许 Planner 在存在空闲 Worker 槽时直接补派第二条机理正交意图；
   - **分级自动续租与有限动态续时（`shouldRenewWorkerLease` + `ExtendTaskDeadline` · `v2.6`）**：种子意图 `0` 次、无 Finding 普通意图最多 `1` 次、已产出 Finding 意图最多 `2` 次；`extend_task_deadline` 单次 `60~600s`、单任务最多 `2` 次、累计上限 `clamp(timeout/3, 5m, 15m)`，杜绝单任务把 45m 拖成 90m 挤占排期。
4. **控制动作（`SteerWorkByPlanner` / `EscalateWork` / `KillWork`）**：
   - `steer_work` 带 2m 冷却与单意图 3 次硬上限；
   - `escalate_work` 原地终止弱模型、保留意图 ID 与工作目录文件，切换目标 `pinned_profile_id` 强模型并标记 `_handoff.terminal_only=true` 重新入队（`v2` 不再注入弱模型 `WORKPAD`）；
   - `kill_work` 中止运行并记录墓碑，防止原地重派死路。
5. **冷图后台分批压缩（`agent/compaction.go` + `server/task_llm.go` · `v2.2` 优化）**：
   - 优先路由至快模型 Provider（`fastFallbackProvider` 复用 `subtaskFastProvider`，不可用时回退 `plannerRuntime`）；
   - 单轮上限 `maxBlocksPerRun = 6`、单块超时 `90s`、总超时 `8m`，且 `major()` 仅作废本轮覆盖到的旧摘要，消除长任务串行重压导致的频繁超时。
6. **重启与运行期孤儿/僵尸意图智能对账**：
   - 运行期：`reconcileZombieIntentsThrottled` 定期调用 `ReconcileZombieIntents` 对账僵尸 `running` 意图；
   - 服务重启：`server/server.go` 先调用 `s.engine.ReconcileZombieIntents(t, 0)`（已产出结论/事实的孤儿直接收口为 `done` 避免重跑，未产出的回退 `open` 并写审计记录），再保留 `ResetRunningIntents()` 作为时钟偏移兜底。
7. **Pi Go 本地 LLM 代理（`server/pi_llm_proxy.go`）**：
   - 按 `baseURL + apiKey hash` 维护进程级并发闸门（默认 3 并发，`ARTEX_LLM_MAX_CONCURRENCY` 可调）；
   - 流开始前遇 429/4055 自动抖动退避重试（最多 4 次）并给同源兄弟 Worker 打 1.5s 自适应冷却；
   - 遇配额耗尽自动按 `llmpool` 切备用 Profile 并重写上游请求 `model`。

## 4. 上下游依赖关系

- **上游**：`server/server.go`、`server/manager.go`、`server/orchestration.go`、`llmpool/`
- **下游**：`agent/planner.go`、`agent/worker.go`、`agent/worker_pi.go`、`agent/compaction.go`、`db.ExplorationStore`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 任务主循环、领取与控制动作 | `server/engine.go` | `Run`, `plannerLoop`, `workerLoop`, `claimNext`, `runIntent`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| 冷图后台快模型分批压缩（`v2.2`） | `agent/compaction.go`, `server/task_llm.go` | `Compactor`, `fastFallbackProvider`, `maxBlocksPerRun`(6), `blockTimeout`(90s) |
| 启动孤儿智能对账 | `server/server.go` | `restoreTaskRuntimes` (`ReconcileZombieIntents(t, 0)`) |
| 零成本探针与遥测快照 | `server/supervisor_probe.go` | `intentTelemetry`, `observeWithSignals`, `setToolBudget`, `RunningIntentTelemetryForPlanner`, `isWAFOrRateLimitSignal` |
| Pi 本地 LLM 并发闸门与重试 | `server/pi_llm_proxy.go` | `llmConcurrencyGate`, `newPiLLMProxyHandler` |
| Agent/Tool 种子与迁移 | `server/orchestration.go` | `src_planner_funnel_v14`（清理 17 条退役/冗余内置工具 + 活跃解绑 + 刷新 `extend_task_deadline` 硬顶口径）, `planner_prompt_src_commander_v11`, `worker_prompt_compact_v8` |
| 通用重试、看门狗与续时硬顶（`v2.6`） | `server/llmretry.go`, `server/watchdog.go`, `server/engine_timeout.go`, `db/tasks.go` | `Watchdog`, `shouldRenewWorkerLease`, `maxLeaseRenewalsFor`, `isSeedIntent`, `MaxDeadlineExtensionCap`, `maxDeadlineExtensionsPerTask`(2) |

## 6. 关联约束与决策

- **关联不变量**：`INV-002`、`INV-003`、`INV-007`、`INV-010`、`INV-011`、`INV-012`
- **关联决策**：[ADR-001](../decisions/ADR-001.md)、[ADR-002](../decisions/ADR-002.md)、[ADR-004](../decisions/ADR-004.md)、[ADR-005](../decisions/ADR-005.md)、[ADR-006](../decisions/ADR-006.md)

## 7. 当前已知问题（`v2.2`）

- `TestFindingWorkflowAutoHintToPlannerAndSetting` 仍存在历史遗留失败（与本次改造无关）。
