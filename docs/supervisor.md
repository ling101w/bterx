# 统一任务指挥官（Planner + Supervisor 合体）、主动模型分级与防黑板污染

面向高度仿真的企业 SRC 漏洞挖掘场景，本方案将单任务内的**进攻规划**与**督战调度（止损、模型分级、打假撤回、同资产情报共享）**收拢到同一个大脑（**升级后的 `planner` / Task Commander**），消除双头指挥冲突与重复上下文损耗；同时保留跨任务 `supervisor_*` 工具供按需多任务巡检使用。

## 1. 为什么合体（单任务唯一指挥官 — SRC 漏斗与跨资产合成）

- **零双头冲突 & Go 层 Quiet Gate**：同一大脑统筹语义评级（`triage_assets`）、派发（`add_intent`）、实时纠偏（`steer_work`）、止损（`kill_work`）与撤回（`retract_fact`）；Go 引擎层内置硬 `Quiet Gate`（`shouldSkipPlannerRound`），在跑意图健康且无硬状态跃迁事件/闹钟时直接跳过唤醒（0 Token 损耗），并移除续租误唤醒。
- **零策略运行期探针与无进展复查闹钟**：Go 引擎层内置零成本内存探针（`server/supervisor_probe.go`），只提供客观遥测（`since_last_progress_seconds`、`tool_calls_since_progress`、`workpad_digest`）与无策略复查闹钟（`progress_checkin`，支持 Planner 在 `add_intent` 自定 `check_in_minutes`，同时覆盖快模型、已升档 `pinned` 强模型与多漏洞场景），100% 由 Planner 拍板继续推进、纠偏、换正交面、升降模型或挂起；Watchdog 将逻辑死循环（`AbortWatchdogLoopStop`）直接交回 Planner 换角度，不再原地重跑。
- **双车道调度 + 同 Host 深度互斥 + WAF 冷却**：`add_intent` 支持 `lane=recon|deep` 与 `host_lock`（`deep` 默认同 Host 互斥），`Engine.claimNext` 自动防止多深度 Worker 互踢登录态或同时打爆同一域名 WAF；连续 429/WAF 信号触发 Host 级自动冷却避让。
- **Planner 语义价值漏斗 + `unscored_inbox` + `cross_asset_clues`**：不做脆性正则猜分，由 Planner 通过 `triage_assets`（或在 `add_intent` 中传 `asset_value_tier`）对资产做 `S/A/B/C/ignore` 语义评级；`graph_overview` 新增 `unscored_inbox` 待评级收件箱与 `cross_asset_clues` 跨资产线索置顶栏，已标 `ignore` 的静态/CDN 噪音退出主视野且不再阻拦早停。
- **条件挂起（`parked` + `revisit_condition`）**：`PLAYBOOK.json` 支持将缺前置的高价值假设标为 `parked` 并写明 `checkpoint` 与 `revisit_condition`，新事实命中条件时自动发 `revisit_triggered` 唤醒 Planner 复开；并彻底移除易失的内存 `TodoWrite` 与残余 CTF/赛题剪枝逻辑，关键调度计数器持久化落库。
- **纯 Go Proof-Carrying 确定性验真器 + `diff_identity`**：新增 `evidence/verifier.go` 与 `traffic/identity_diff.go`，支持 `verify_poc` 前置核验与 `report_finding(verify_spec)` 落库门禁（涵盖 `idor_triplet` 三元组 + SPA 200 壳拦截、`cors`、`open_redirect`、`secret_leak` 去占位符、`oob_nonce`、`http_replay`、`boolean_blind` 抗 LB 轮询交错重放、`time_blind` 中位数统计）；`deterministic_reject` 禁止通过 `ProveGoal`。
- **身份矩阵 + ADR-001 Nonce 隔离围栏 + 后台 Dreamer 拼图合成**：`graph_overview` 新增脱敏 `identity_matrix` 与只读 `dreamer_leads`；Planner/Worker/Dreamer 的目标来源数据全部包裹在单消息随机 Nonce 围栏（`agent/data_envelope.go`）内防反注入；`server/dreamer.go` 在低频冷却窗口内执行无工具、严格原文引用校验的跨资产拼图合成。

## 2. Task Commander（Planner）新增能力

白名单在 `agent/planner_policy.go` 强制收敛，依然严禁 Planner 直接执行命令、读写目标或联网。

| 权力类别 / 能力 | 工具 / 字段 | 代码位置 |
| --- | --- | --- |
| 执行控制 · 主动模型分级与幂等派单 | `add_intent(..., pinned_profile_id, model_reason, idempotency_key)` + `list_llm_profiles`（重复活跃意图幂等复用，不重复派单） | `agent/tools.go`、`server/engine.go`、`server/supervisor_probe.go` |
| 执行控制 · 实时纠偏与止损留墓碑 | `steer_work(intent_id, message)` 与 `kill_work(intent_id, reason)`（只管执行，不直接篡改证据） | `agent/tools.go`、`db/supervisor.go` |
| 证据修订 · 追加式撤回与历史审计 | `retract_fact(fact_id, state, reason, evidence_activity_id, cascade_stop_intents)`：归属 `evidence_revision` 权限，追加不可覆盖的 `retraction_history`，不删节点；`cascade_stop_intents` 默认 `false`（返回 `dependent_active_intent_ids` 交由显式执行控制决策） | `agent/commander.go`、`db/supervisor.go` |
| 按需资产备注（当前任务隔离） | `record_asset_note(asset_ids, summary, detail)` 写入本任务备注，Worker 按需通过 `list_asset_notes(asset_ids)` 查证（不跨任务串读） | `agent/commander.go`、`db/supervisor.go` |
| 零成本探针与协调者容错 | 探针异常按稳定键幂等去重；任务终态后迟到结果不改终态；协调者连续失败耗尽重试后明确暂停（`paused_by_coordinator_failure`） | `server/supervisor_probe.go`、`server/engine.go`、`server/manager.go` |

## 3. Intent 级主动模型路由

- `add_intent` 校验 `pinned_profile_id` 有效后写入 `intent.payload.pinned_profile_id`。
- `Engine.runWorkerStep` 与 `Engine.runDetachedIntent` 认领/恢复意图时优先通过 `workerResolve(t, WorkerSlot{ProfileID: pinnedID})` 走对应的 `pinnedWorkers[profileID]`；常规意图留空 `pinned_profile_id` 继续走默认快模型。

## 4. 写入口防幻觉门禁与撤回传播阻断

- `record_fact` 新增可选 `evidence_activity_id`（校验归属本探索）和 `asset_note`。
- `classifyFactInitialState` 对声称 `observed` 或高影响结论（如鉴权绕过、越权、未授权访问、有效凭据等）但缺少文本 `evidence` 且无有效非错误 `evidence_activity_id` 的事实，自动降级为 `unverified`。
- `graph_overview` 过滤 `retracted` 事实（仅在 `retracted_facts` 与 `chain_view.tombstones` 留墓碑），显式标注 `unverified` / `disputed`；`add_intent` 拒绝以 `retracted` 事实作为 `parent_ids`。

## 5. 当前证据优先：默认关闭自动注入，保留按需检索（Pull-First）

- **默认关闭自动注入**：`Worker.execute` 默认**不再**自动往系统提示词塞入同资产备注、避坑卡或机理卡（显式配置 `ARTEX_AUTO_INJECT_NOTES=1` / `ARTEX_AUTO_INJECT_CARDS=1` 才开启），确保当前实测证据优先于历史经验。
- **按需查证提示**：Worker 按需调用 `kb_query(query, tech, signal, category)` 查阅离线机理/核查卡，或调用 `list_asset_notes(asset_ids)` 查阅**本任务内**锚定到可见资产的备注。所有返回均明确声明“仅为查证提示，非事实、非授权、非验收标准”，且附带 `source`（来源）、`applicable_when`（适用条件）与 `invalidation_conditions`（失效条件）。
- **严格作用域隔离**：`kb_query` 强制校验 `KBScopeAuth`，默认只可读 `scope: generic` 通用卡；跨项目/跨企业私有卡必须持有匹配权限，绝不按同名对象/域名串任务（详见 [worker-runtime-and-mechanisms.md](worker-runtime-and-mechanisms.md)）。

## 6. 跨任务只读/督战工具（可选）

`server/supervisor_tools.go` 保留 `supervisor_board` / `supervisor_inspect` 等 7 个跨任务原生工具并绑定给 `chain_reviewer`。单任务场景下由合体后的 `planner` 独立负责，无需开启定时 `chain_reviewer`；多任务并行时可按需启用作跨任务总览与协调。
