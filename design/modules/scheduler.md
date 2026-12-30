# Scheduler & Engine 模块（调度引擎、探针、后台压缩与统一 LLM 限流）

## 1. 设计目的

驱动单个任务的完整生命周期：协调 Planner 唤醒节流、多 Worker 全并发无锁领取、WAF 冷却避让与 OOS 域名过滤、零成本运行期遥测、协调者容错暂停、孤儿意图自愈、后台冷图分批压缩、跨 Go Agent 与 Pi Worker 的统一并发限流与故障转移。

## 2. 输入与事件源

- 外部控制：任务创建/暂停/恢复/删除、计划时间窗、人工消息、任务截止时间（`deadlineCoordinator`）
- 内部运行事件：`Task.enqueueRuntimeTrigger`（带稳定键窗口幂等去重）
- Worker 活动流：`emitActivity` → 同步喂给 `intentTelemetry.observeWithSignals`

## 3. 核心调度机制

1. **全并发无锁领取、WAF 冷却与 OOS 域名隔离（`Engine.claimNext`）**：
   - **彻底取消意图级互斥锁**：已删除 `host_lock`、`resource_key` 与 `lane` 调度锁及预占表，多资产与单大站多模块深挖 100% 全并发放开，根除因锁键冲突或误提导致的 Worker 串行空转；
   - **WAF 冷却 + OOS 域名过滤**：`claimNext` 仅校验 `resolveIntentHosts`（已通过 `stripOOSHostClauses` 与具体非 IP 主机保护过滤掉提示词中的 OOS 禁测域名）是否处于 5 分钟 Host 级 WAF 冷却（单主机连续命中 ≥3 次 429/WAF 信号触发，并穿透 Quiet Gate 唤醒 Planner）；防重复测试与测试数据污染交给 `coverage_key`、`coverage_items` 与 `object_experiments`。
2. **单目标开路种子意图与短天花板（`seed_first_intent`）**：
   - **工作方式**：默认建任务时，若目标是单个站点/单道题（描述+目标中不足 2 个独立域名/IP），系统自动直接创建 1 条“开路种子意图（`seed=true`）”，让 Worker 跳过首轮 Planner 等待立即开始摸底；若检测到 ≥2 个独立主机/IP 的多资产清单，则自动关闭该开关，交由 Planner 首轮直接并行拆分多条任务线（调用方显式传 `true`/`false` 时严格按传参生效）；
   - **短天花板保护**：开路种子意图强制绑定 `tool_budget=100`、`run_seconds=900`（15 分钟硬墙钟上限）且禁止自动续租（`0` 次），确保摸底后按时交棒给 Planner 统筹后续多路攻坚，不会单路死磕。
3. **零成本内存探针、审批冻结墙钟、复查闹钟与分级续租/续时硬顶（`server/supervisor_probe.go` + `server/watchdog.go` + `server/engine_timeout.go`）**：
   - **审批冻结墙钟（`design-v2.8.0-6a2f16b`）**：`PreToolUse` 等待人工审批期间自动通过 `ObserveApprovalWait` 冻结 Worker 墙钟预算扣除（累计冻结上限 30m），不再因人工响应慢而误杀运行中意图；
   - **死目标自动暂停闸门（`server/target_liveness.go`）**：意图结案后先于 Challenger 评估连续不可达序列，仅当连续 `≥4` 条零发现结案意图跨越 `≥30m` 均为纯目标基础设施不可达且无代理故障/在跑健康 Worker 时，自动以 `paused_by_target_unreachable` 暂停任务并阻断后续 Challenger；
   - **盲点破局官调度（`server/challenger.go`）**：意图结案后检查 `barren_streak >= 3` 或 `findingsless_trailing >= 12` 自动异步触发单飞 `Challenger`；
   - **高信噪比运维告警与持续 ASM 监控（`notify/` + `server/notifier.go` + `server/monitors.go`）**：将模型额度/鉴权硬故障与无健康备用时的持续限流熔断（`llm_rate_limited`）、出口代理重连耗尽致任务卡停（`proxy_exhausted`）、协调者异常暂停、任务完成/超时、监控去噪变更统一接入 `notification_events` 令牌桶出站（同 key 30m 冷却去重；默认排除 `approval_pending` 及可自愈的代理切换/单节点冷却/首次短冷却限流）；同时已暂停任务的漏洞推送在分派、清理与领取三层静音，且已送达 `finding_created` 不再重复建投递；
   - 实时跟踪每个在跑 Worker 的 `toolCalls` / `toolBudget` / `lastTool` / `lastProgressNote` / `sinceLastProgress` / `consecutiveErrors` / `repeatedToolCalls`；
   - 仅在确定性异常（完全相同调用重复 ≥5 次，或预热 90s 后连续非瞬态错误 ≥5 次）或无进展闹钟到点（快模型 15m / 强模型 25m / 或自定义 `check_in_minutes`）时唤醒 Planner，并在空闲槽位可用时支持 Planner 补派机理正交线；
   - **分级租约续期**：种子意图 `0` 次、无 Finding 普通意图最多 `1` 次、已产出 Finding 意图最多 `2` 次；
   - **有限动态任务续时**：`extend_task_deadline` 单次 `60~600s`、单任务最多 `2` 次、累计上限 `clamp(timeout/3, 5m, 15m)`；计数采用互斥锁原子预占与失败回滚（`reserveDeadlineExtension` / `releaseDeadlineExtension`），在超时复活（`resetTimeoutRevival`）和任务清理时自动清空（`clearDeadlineExtensions`）。
4. **控制动作（`SteerWorkByPlanner` / `EscalateWork` / `KillWork`）**：
   - `steer_work` 带 2m 冷却与单意图 3 次硬上限；
   - `escalate_work` 原地终止弱模型、保留意图 ID 与工作目录文件，切换目标 `pinned_profile_id` 强模型并标记 `_handoff.terminal_only=true` 重新入队（代码层拦截同 Profile/同模型同档原地升档与非 `blocked` 重复升档）；
   - `kill_work` 中止运行并记录墓碑，防止原地重派死路。
5. **冷图后台快模型分批压缩（`agent/compaction.go` + `server/task_llm.go`）**：
   - 优先走 `fastFallbackProvider`（复用 `fastModelProvider`，不可用时回退 `plannerRuntime`）；
   - 单轮上限 `maxBlocksPerRun = 6`、单块超时 `90s`、总超时 `8m`；满载且成员/版本未变更的历史 Digest 自动冻结（`partitionSealedDigests`），仅对未满碎片与脏摘要触发 `major()` 重组并仅作废本轮覆盖到的旧摘要，根除长任务摘要作废涟漪风暴。
6. **重启与运行期孤儿意图智能对账**：
   - 运行期定期调用 `ReconcileZombieIntents` 回收失去活跃句柄的僵尸意图；
   - 服务重启恢复任务时优先调用 `ReconcileZombieIntents(t, 0)`：已产出结论/事实的孤儿直接收口为 `done`（避免重复重跑），未产出的回退为 `open` 并写审计记录，再由 `ResetRunningIntents()` 做时钟偏移兜底。
7. **统一 Profile 并发信号量与 Pi Go 本地 LLM 代理（`agent/request_limiter.go` + `server/pi_llm_proxy.go`）**：
   - `llm_profiles` 支持 Profile 级 `max_concurrency`（`>= 0`，`0` 表示不限制），由共享的 `agent.RequestLimiter` 以 in-flight 并发信号量 + 滚动 RPS/RPM 窗口统一管控；Go 侧 Agent（Planner/Challenger/Compactor/Norma/Chat）经 `releaseOnCloseBody` 持有槽位直至流式 `resp.Body.Close()`，Pi Worker 经 `pi_llm_proxy.acquireSlot` 复用同一 Profile 的 `RequestLimiter`；
   - Profile 配置 `max_concurrency > 0` 时，Go 侧与 Pi 侧共享同一并发上限，并保留按 `baseURL + apiKey hash` 维护的 429 自适应冷却（`WaitPacing`）；未配置 `max_concurrency` 时沿用默认 3 并发闸门（`ARTEX_LLM_MAX_CONCURRENCY` 可调）；
   - 通过 `POST /api/llm/profiles` 更新限流或并发参数后即刻调用 `RequestLimiter.Configure` 热生效并唤醒等待协程；
   - 流开始前遇 429/4055 自动抖动退避重试（最多 4 次）并给同源兄弟 Worker 打 1.5s 自适应冷却；硬额度耗尽（含智谱 `code:"1310"` 等周期上限）0 重试硬熔断并解析重置时间戳延长 `open_until`（最长 7d），有备用时切换 Profile 并重写 `model`，无备用时将 `429` 改写为 `402` 阻断 Pi 内层重试；`pinned_profile_id` 熔断且无同家族健康替代时直接标 `blocked` 交还 Planner 决策。

## 4. 上下游依赖关系

- **上游**：`server/server.go`、`server/manager.go`、`server/orchestration.go`、`llmpool/`
- **下游**：`agent/planner.go`、`agent/worker.go`、`agent/worker_pi.go`、`agent/compaction.go`、`db.ExplorationStore`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 任务主循环、领取、种子开关与控制动作 | `server/engine.go`, `server/server.go` | `Run`, `StopAll`, `plannerLoop`, `workerLoop`, `claimNext`, `resolveSeedFirstIntentForTask`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| 冷图后台快模型分批压缩与满载冻结 | `agent/compaction.go`, `server/task_llm.go` | `Compactor`, `partitionSealedDigests`, `fastFallbackProvider`, `maxBlocksPerRun`(6), `blockTimeout`(90s) |
| 死目标自动暂停闸门与 Reporter 触发快车道 | `server/target_liveness.go`, `server/scheduler.go`, `server/conversations.go` | `evaluateDeadTargetStreak`, `maybePauseOnDeadTarget`, `buildReporterFastTrackContext` |
| 零成本探针与遥测快照 | `server/supervisor_probe.go` | `intentTelemetry`, `observeWithSignals`, `setToolBudget`, `RunningIntentTelemetryForPlanner`, `isWAFOrRateLimitSignal` |
| 统一 Profile 并发限流与 Pi 本地代理 | `agent/request_limiter.go`, `server/pi_llm_proxy.go`, `db/config.go` | `RequestLimiter.Configure`, `Acquire`, `releaseOnCloseBody`, `llmConcurrencyGate.WaitPacing`, `piLLMProxy.acquireSlot` |
| 代码即真相目录同步与事务型启动迁移 | `db/config.go`, `db/tools.go`, `db/migrations.go`, `server/assembly.go`, `server/orchestration.go` | `SyncSystemPrompt`, `SyncSystemTool`, `PruneRetiredSystemTools`, `DB.RunOnceMigration`, `seedOrchestrationTools` |
| 通用重试、看门狗与原子续时硬顶 | `server/llmretry.go`, `server/watchdog.go`, `server/engine_timeout.go`, `db/tasks.go` | `Watchdog`, `shouldRenewWorkerLease`, `maxLeaseRenewalsFor`, `isSeedIntent`, `MaxDeadlineExtensionCap`, `reserveDeadlineExtension`, `clearDeadlineExtensions` |

## 6. 关联约束

- **关联不变量**：`INV-002`、`INV-003`、`INV-007`、`INV-010`、`INV-011`、`INV-012`、`INV-013`、`INV-014`
