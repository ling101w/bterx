# Memory 模块（多层记忆、资产简报、知识库与 Dreamer）

## 1. 设计目的

在不同时间尺度（单意图内 / 同资产跨轮 / 单任务全局 / 跨任务经验）提供**边界清晰、低失真、不覆盖当前实测证据**的记忆承载层，解决“长跑上下文腐烂”“跨轮重复踩坑”与“弱模型主观幻觉污染下游”三大问题。

## 2. 六层记忆总览（`v1`）

| 层级 | 载体与路径 | 作用域 | 读写方式 | 核心防失真机制 |
|---|---|---|---|---|
| **L0 规划滚动备忘** | `<taskDir>/PLANNER_MEMO.md` | 单任务 Planner | 零工具调用：回复末尾 `<planner_memo>` 覆写 ≤600 字；静默轮自动沿用 | 仅存黑板未覆盖的策略主线/全局规则/`PARKED:` 挂起条件；无变化不输出不覆写 |
| **L1 共享探索黑板** | PostgreSQL (`exploration_nodes` / `assets` / `task_intelligence`) | 单任务全局（权威源） | 结构化工具写入；`graph_overview` 预取 | 写入口防幻觉降级 `unverified`；`retract_fact` 追加审计历史 |
| **L2 局部战术黑板** | `<taskDir>/i<intentID>/WORKPAD.json` | 单意图 Worker | `update_workpad`（≤6KB 硬上限）；清爽换班接力注入 | 强模型升档时**独立标注低可信 Nonce 围栏**，与高可信原始终端输出物理分层 |
| **L3 资产跨轮简报（v1 新增）** | `<taskDir>/briefs/asset_<id>.md` | 同资产跨多轮意图 | 轮末代码确定性从 findings/facts/`WORKPAD` 合成追加；≤12KB UTF-8 尾截断 | 确定性合成不靠模型自由总结；注入首轮 user 消息经 Nonce 围栏隔离；同资产 ≥ 第 2 轮自动在 system 注入换面纪律 |
| **L4 离线机理/避坑知识库** | `knowledge/mechanisms/` + `pitfall-cards/` | 跨任务只读参考 | **默认关闭自动注入**；Worker 按需 `kb_query(query, tech, signal)` | 强制 `KBScopeAuth` 作用域隔离；返回强制附带 `source` / `applicable_when` / `invalidation_conditions` |
| **L5 后台拼图与跨任务经验** | `server/dreamer.go` + `extensions/experience/` | 单任务跨资产 / 跨任务方法卡 | Dreamer 每 ≥6 新 confirmed 事实且 10m 冷却跑一次；经验需 `ask_experience` 按需查 | Dreamer 无工具 + 严格原文引用校验；经验卡片默认 `candidate`，仅管理员独立审核可置 `verified` |

> **[待探讨批注 · Dreamer 扩展]** 目前 Dreamer 仅输出跨资产组合攻击线索；后续可评估是否扩展跨子域模式迁移、高危链缺口诊断与事实矛盾巡检提醒。

## 3. Pi 上下文压缩检查点（确定性抗衰减）

当 Pi Worker 对话长度触发压缩时，`bterx-bridge.mjs` 拦截 `session_before_compact` 并向本地 Go 桥接请求 `POST /checkpoint` → `buildPiCheckpoint(ts, intent, runDir)`：
- **严格隔离**：仅汇总当前意图及同资产锚定的 findings（≤15）、facts（≤20）、其他车道跨资产高杠杆线索（≤5）、当前 `WORKPAD.json` 以及同资产 `briefs/asset_<id>.md` 尾部（≤2,000 字符）；
- 避免自由 LLM 总结造成多轮压缩事实失真。

## 4. 上下游依赖关系

- **上游**：`agent/worker.go`、`agent/worker_pi.go`、`agent/planner.go`、`db.ExplorationStore`
- **下游**：`agent/planner.go`（读取 `PLANNER_MEMO.md` 与 `dreamer_leads`）、`agent/worker.go`（读取 `briefs/` 与 `WORKPAD.json`）

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Planner 零工具滚动备忘 | `agent/planner_memo.go` | `LoadPlannerMemo`, `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| 单意图战术黑板 | `agent/workpad.go` | `LoadWorkpad`, `RenderWorkpadBlock`, `RecordWorkpadSteer` |
| 按资产跨轮简报（v1） | `agent/asset_brief.go` | `LoadAssetBrief`, `AppendAssetBrief`, `RenderAssetBriefsExcerpt`, `RecordIntentAssetBriefs` |
| Pi 确定性压缩检查点 | `agent/worker_pi.go` | `buildPiCheckpoint` |
| 按需机理知识库 | `agent/kb_query.go`, `agent/mechanism_cards.go`, `agent/pitfall_cards.go` | `NewKBQueryToolWithScope`, `MatchMechanismCardsWithScope` |
| 后台 Dreamer 拼图 | `server/dreamer.go`, `agent/dreamer.go` | `maybeTriggerDreamer`, `VerifyDreamerProposal` |
| 冷历史图摘要 | `agent/coldgraph.go` | `coldgraph` |

## 6. 关联约束与决策

- **关联不变量**：`INV-004`、`INV-005`、`INV-008`
- **关联决策**：[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)

## 7. 当前已知问题与待观测点（`v1`）

- `briefs/asset_<id>.md` 在多资产轮番长跑下的实际去重与避坑收益待 `EXP-001` 验证。
- `agent/playbook.go` 仍保留用于历史兼容与测试，当前 Planner 主链路已切换到 `agent/planner_memo.go`。
