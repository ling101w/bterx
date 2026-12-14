# 统一任务指挥官（Planner + Supervisor 合体）、主动模型分级与防黑板污染

面向高度仿真的企业 SRC 漏洞挖掘场景，本方案将单任务内的**进攻规划**与**督战调度（止损、模型分级、打假撤回、同资产情报共享）**收拢到同一个大脑（**升级后的 `planner` / Task Commander**），消除双头指挥冲突与重复上下文损耗；同时保留跨任务 `supervisor_*` 工具供按需多任务巡检使用。

## 1. 为什么合体（单任务唯一指挥官 — SRC 漏斗与跨资产合成）

- **零双头冲突 & Go 层 Quiet Gate**：同一大脑统筹语义评级（`triage_assets`）、派发（`add_intent`）、实时纠偏（`steer_work`）、止损（`kill_work`）与撤回（`retract_fact`）；Go 引擎层内置硬 `Quiet Gate`（`shouldSkipPlannerRound`），在跑意图健康且无硬状态跃迁事件/闹钟时直接跳过唤醒（0 Token 损耗），并移除续租误唤醒。
- **零策略运行期探针与无进展复查闹钟**：Go 引擎层内置零成本内存探针（`server/supervisor_probe.go`），只提供客观遥测（`since_last_progress_seconds`、`tool_calls_since_progress`、`workpad_digest`）与无策略复查闹钟（`progress_checkin`，支持 Planner 在 `add_intent` 自定 `check_in_minutes`，同时覆盖快模型、已升档 `pinned` 强模型与多漏洞场景），100% 由 Planner 拍板继续推进、纠偏、换正交面、升降模型或挂起；Watchdog 将逻辑死循环（`AbortWatchdogLoopStop`）直接交回 Planner 换角度，不再原地重跑。
- **双车道调度 + 同 Host 深度互斥 + WAF 冷却**：`add_intent` 支持 `lane=recon|deep` 与 `host_lock`（`deep` 默认同 Host 互斥），`Engine.claimNext` 自动防止多深度 Worker 互踢登录态或同时打爆同一域名 WAF；连续 429/WAF 信号触发 Host 级自动冷却避让。
- **Planner 语义价值漏斗 + `unscored_inbox` + `cross_asset_clues`**：不做脆性正则猜分，由 Planner 通过 `triage_assets`（或在 `add_intent` 中传 `asset_value_tier`）对资产做 `S/A/B/C/ignore` 语义评级；`graph_overview` 新增 `unscored_inbox` 待评级收件箱与 `cross_asset_clues` 跨资产线索置顶栏，已标 `ignore` 的静态/CDN 噪音退出主视野且不再阻拦早停。
- **条件挂起（`parked` + `revisit_condition`）**：`PLAYBOOK.json` 支持将缺前置的高价值假设标为 `parked` 并写明 `checkpoint` 与 `revisit_condition`，新事实命中条件时自动发 `revisit_triggered` 唤醒 Planner 复开；并彻底移除易失的内存 `TodoWrite`，关键调度计数器持久化落库。

## 2. Task Commander（Planner）新增能力

白名单在 `agent/planner_policy.go` 强制收敛，依然严禁 Planner 直接执行命令、读写目标或联网。

| 能力 | 工具 / 字段 | 代码位置 |
| --- | --- | --- |
| 主动模型分级 | `add_intent(..., pinned_profile_id, model_reason)` + `list_llm_profiles`（且多档位时自动折入 `graph_overview.llm_profiles`） | `agent/tools.go`、`server/engine.go`、`server/supervisor_probe.go` |
| 止损留墓碑 | `kill_work(intent_id, reason)` 支持终止运行中或排队/暂停意图，并将 `reason` 写入 `delete_reason` 墓碑 | `agent/tools.go`、`db/supervisor.go` |
| 防幻觉撤回 + 级联止损 | `retract_fact(fact_id, state, reason, evidence_activity_id, cascade_stop_intents)` 将假阳性标为 `retracted` / `disputed` 并自动停掉下游活跃意图 | `agent/commander.go`、`db/supervisor.go` |
| 实时情报搬运 + 资产共享 | `steer_work(..., also_asset_note, asset_ids)` 与 `record_asset_note(asset_ids, summary, detail)` | `agent/tools.go`、`agent/commander.go` |
| 零成本运行期探针 | `running_intents` 自动附加 `running_seconds`、`idle_seconds`、`consecutive_errors`、`repeated_tool_calls`、`alerts` 并异常自动唤醒 | `server/supervisor_probe.go`、`server/engine.go`、`server/manager.go` |

## 3. Intent 级主动模型路由

- `add_intent` 校验 `pinned_profile_id` 有效后写入 `intent.payload.pinned_profile_id`。
- `Engine.runWorkerStep` 与 `Engine.runDetachedIntent` 认领/恢复意图时优先通过 `workerResolve(t, WorkerSlot{ProfileID: pinnedID})` 走对应的 `pinnedWorkers[profileID]`；常规意图留空 `pinned_profile_id` 继续走默认快模型。

## 4. 写入口防幻觉门禁与撤回传播阻断

- `record_fact` 新增可选 `evidence_activity_id`（校验归属本探索）和 `asset_note`。
- `classifyFactInitialState` 对声称 `observed` 或高影响结论（如鉴权绕过、越权、未授权访问、有效凭据等）但缺少文本 `evidence` 且无有效非错误 `evidence_activity_id` 的事实，自动降级为 `unverified`。
- `graph_overview` 过滤 `retracted` 事实（仅在 `retracted_facts` 与 `chain_view.tombstones` 留墓碑），显式标注 `unverified` / `disputed`；`add_intent` 拒绝以 `retracted` 事实作为 `parent_ids`。

## 5. 同资产实时共享、确定性避坑卡与机理核查卡（Push + Pull）

- `Worker.execute` 在装配系统提示时，自动查询本任务 `AssetNotesForAssets(intentAssetIDs)` 并注入同资产实时共享备注（`confirmed` 且排除 `retracted` / `disputed`）。
- `agent/pitfall_cards.go` 按目标资产指纹、技术栈与意图文本做确定性匹配（内置轻量核验卡，并支持从 `<workDir>/pitfall-cards/*.json` 扩展自定义 JSON 卡片），最多推送 3 条，零模型调用开销。
- `agent/mechanism_cards.go` 同步扫描 `knowledge/mechanisms/*.md` 的 Frontmatter 触发条件（`triggers.techs` / `triggers.signals`），自动推送最多 3 条机理与差分核查卡的路径指针与摘要；Worker 也可通过 `kb_query(query, tech, signal, category)` 按需检索并用 `read(path, offset, limit)` 精读全文（详见 [worker-runtime-and-mechanisms.md](worker-runtime-and-mechanisms.md)）。

## 6. 跨任务只读/督战工具（可选）

`server/supervisor_tools.go` 保留 `supervisor_board` / `supervisor_inspect` 等 7 个跨任务原生工具并绑定给 `chain_reviewer`。单任务场景下由合体后的 `planner` 独立负责，无需开启定时 `chain_reviewer`；多任务并行时可按需启用作跨任务总览与协调。
