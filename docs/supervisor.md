# 统一任务指挥官（Planner + Supervisor 合体）、主动模型分级与防黑板污染

面向高度仿真的企业 SRC 漏洞挖掘场景，本方案将单任务内的**进攻规划**与**督战调度（止损、模型分级、打假撤回、同资产情报共享）**收拢到同一个大脑（**升级后的 `planner` / Task Commander**），消除双头指挥冲突与重复上下文损耗；同时保留跨任务 `supervisor_*` 工具供按需多任务巡检使用。

## 1. 为什么合体（单任务唯一指挥官 — SRC 漏斗与跨资产合成）

- **零双头冲突 & Go 层 Quiet Gate**：同一大脑统筹语义评级（`triage_assets`）、派发（`add_intent`）、实时纠偏（`steer_work`）、止损（`kill_work`）与撤回（`retract_fact`）；Go 引擎层内置硬 `Quiet Gate`（`shouldSkipPlannerRound`），在跑意图健康且无硬状态跃迁事件/闹钟时直接跳过唤醒（0 Token 损耗），并移除续租误唤醒。
- **零策略运行期探针与无进展复查闹钟**：Go 引擎层内置零成本内存探针（`server/supervisor_probe.go`），只提供客观遥测（`since_last_progress_seconds`、`tool_calls_since_progress`、`workpad_digest`）与无策略复查闹钟（`progress_checkin`，支持 Planner 在 `add_intent` 自定 `check_in_minutes`，同时覆盖快模型、已升档 `pinned` 强模型与多漏洞场景），100% 由 Planner 拍板继续推进、纠偏、换正交面、升降模型或挂起；Watchdog 将逻辑死循环（`AbortWatchdogLoopStop`）直接交回 Planner 换角度，不再原地重跑。
- **双车道调度 + 同 Host 深度互斥 + WAF 冷却**：`add_intent` 支持 `lane=recon|deep` 与 `host_lock`（`deep` 默认同 Host 互斥），`Engine.claimNext` 自动防止多深度 Worker 互踢登录态或同时打爆同一域名 WAF；连续 429/WAF 信号触发 Host 级自动冷却避让。
- **Planner 语义价值漏斗 + `unscored_inbox` + `cross_asset_clues`**：不做脆性正则猜分，由 Planner 通过 `triage_assets`（或在 `add_intent` 中传 `asset_value_tier`）对资产做 `S/A/B/C/ignore` 语义评级；`graph_overview` 新增 `unscored_inbox` 待评级收件箱与 `cross_asset_clues` 跨资产线索置顶栏，已标 `ignore` 的静态/CDN 噪音退出主视野且不再阻拦早停。
- **条件挂起（`parked` + `revisit_condition`）与高密度 PLAYBOOK**：`PLAYBOOK.json` 精简为只承载黑板未覆盖的 `phase`、`global_rules` 与缺前置挂起项（`parked` + `checkpoint` + `revisit_condition`），向 Planner 以高密度单行格式渲染；新事实命中条件时自动发 `revisit_triggered` 唤醒 Planner 复开；并彻底移除内存 `TodoWrite` 与残余 CTF/赛题剪枝逻辑，关键调度计数器持久化落库。
- **原地强模型接力（`escalate_work`）**：S/A 级资产快模型卡壳时，Planner 可直接调用 `escalate_work(intent_id, target_profile_id, reason)` 原地移交强模型接力（保留同意图 ID 与工作目录真实文件），系统以双层 Nonce 围栏交接：① 高可信的客观终端/工具原始返回与磁盘文件（`terminal_evidence`）；② 显式标注低可信的前任 `WORKPAD.json`（`prior_weak_model_workpad_untrusted`，仅供了解路径、严禁轻信主观否定）。
- **漏洞优先入库 + 下游确定性验真（`verify_poc` / `diff_identity`）+ 全量录包设置开关**：Worker 专精挖掘，发现漏洞优先直接 `report_finding` 入库；纯 Go Proof-Carrying 确定性验真器（`evidence/verifier.go`，覆盖 `idor_triplet`、SPA 200 壳拦截、`cors`、`open_redirect`、`secret_leak`、`http_replay`、`boolean_blind`、`time_blind`，不含 OOB）与 `diff_identity` 下沉到下游报告/复测 Agent（`reporter`/`retester`）；默认恢复全量 MITM 录包，并在平台设置提供 `worker_full_mitm_capture` 开关可按需切回 `bterx-capture`。
- **任务物料/凭据库 + Worker 1 行索引 + Nonce 围栏 + Dreamer**：新增 `list_materials` / `get_material` / `save_material`（复用 `task_intelligence`，Planner 仅见脱敏目录，Worker 开工自动附带 1 行备注与物料目录索引按需拉取）；Planner/Worker/Dreamer 的目标来源数据全部包裹在单消息随机 Nonce 围栏（`agent/data_envelope.go`）内防反注入；`server/dreamer.go` 在低频冷却窗口内执行无工具、严格原文引用校验的后台跨资产拼图合成并主动通过 `dreamer_advice` 唤醒 Planner。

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

## 6. 旧版 `chain_reviewer` 退场说明

旧版周期性 `chain_reviewer` 已停用（调度器忽略 `chain_reviewer` 触发器，启动迁移 `retire_chain_reviewer_v1` 自动关闭存量库中的 `chain_reviewer` agent 与触发器，不再默认绑定 `supervisor_*` / `chain_review_*` 工具）；跨资产/跨链路复盘与拼图统一由无工具、带原文引用校验的后台 `Dreamer`（`server/dreamer.go`）与合体后的 `planner` 接管。
