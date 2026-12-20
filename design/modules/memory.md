# Memory 模块（五层记忆、资产简报、知识库与增强 Dreamer）

## 1. 设计目的

在不同时间尺度（Planner 轮间 / 单任务全局 / 同资产跨轮 / 跨任务经验）提供**边界清晰、低失真、不覆盖当前实测证据**的记忆承载层，解决“长跑上下文腐烂”“跨轮重复踩坑”与“弱模型主观幻觉污染下游”三大问题。`v2` 起彻底退役高冗余的 `WORKPAD.json`，收敛为职责无重叠的五层结构。

## 2. 五层记忆总览（`v2` · 已退役 `WORKPAD.json`）

| 层级 | 载体与路径 | 作用域 | 读写方式 | 核心防失真机制 |
|---|---|---|---|---|
| **L0 规划极简备忘** | `<taskDir>/PLANNER_MEMO.md` | 单任务 Planner | 零工具调用：回复末尾 `<planner_memo>` 覆写 **≤600 字符**，固定三段「`上轮要点` / `本轮动作` / `PARKED:` 挂起触发行」 | 禁止反复压缩全部历史导致细节衰减；仅记录本轮增量与上一轮仍有效要点；无变化不输出不覆写 |
| **L1 共享探索黑板** | PostgreSQL (`exploration_nodes` / `assets` / `task_intelligence`) | 单任务全局（权威源） | 结构化工具写入；`graph_overview` 预取 | 写入口防幻觉降级 `unverified`；`retract_fact` 追加审计历史 |
| **L2 资产跨轮简报** | `<taskDir>/briefs/asset_<id>.md` | 同资产跨多轮意图 | 轮末代码确定性从本轮 findings/facts + **工作目录真实产物文件清单（`listRunDirArtifacts`）** 合成追加；≤12KB UTF-8 尾截断 | 确定性合成不靠模型自由总结、也不依赖已退役的 `WORKPAD.json`；注入首轮 user 消息经 Nonce 围栏隔离；同资产 ≥ 第 2 轮自动在 system 注入换面纪律 |
| **L3 离线机理/避坑知识库** | `knowledge/mechanisms/` + `pitfall-cards/` | 跨任务只读参考 | **默认关闭自动注入**；Worker 按需 `kb_query(query, tech, signal)` | 强制 `KBScopeAuth` 作用域隔离；返回强制附带 `source` / `applicable_when` / `invalidation_conditions` |
| **L4 增强 Dreamer 与跨任务经验** | `server/dreamer.go` + `agent/dreamer.go` + `extensions/experience/` | 单任务跨资产/跨子域 + 跨任务方法卡 | Dreamer 每新增 ≥6 条 confirmed 事实（按单调递增 `lastMaxFactID` 计数，解除 120 上限）且满 10m 冷却跑一次；`Thinking: "disabled"` + `MaxTokens 4096→8192` 阶梯防思考模型截断；经验需 `ask_experience` 按需查 | Dreamer **无工具 + `truncateUTF8Bytes` 安全截断 + 逐条宽容过滤与严格逐字原文引用校验（`v2.5`：单条瑕疵仅跳过不整包作废）**，覆盖 6 类提案；经验卡片默认 `candidate`，仅管理员独立审核可置 `verified` |

> **为什么退役 `WORKPAD.json`（`v2`）**：在引入 `last_progress_note`（巡检看进度）和 `briefs/asset_<id>.md`（同资产跨轮交接）后，`WORKPAD.json` 功能已完全重叠，反而让 Worker 多维护 2 个工具和一套易失真的手写 JSON，并在强模型升档时制造低可信噪声。`v2` 已解绑 `update_workpad` / `get_worker_workpad` 并清空其 PG 工具绑定；`agent/workpad.go` 仅保留以兼容历史代码与回归测试。

## 3. 增强版后台 Dreamer（`v2` · 6 类只读提案）

Dreamer 始终保持**低频（≥6 条新 confirmed 事实且 10 分钟冷却）、零工具调用、严格原文引用校验（`VerifyDreamerProposal`）**的安全边界，在 `v2` 中新增 `asset` 与 `intent` 只读信源，支持 6 类提案（单次上限仍为 ≤3 条）：

1. `cross_asset_chain`：跨资产多步组合攻击链线索；
2. `contradiction`：已有事实/结论间的客观矛盾巡检；
3. `coverage_gap`：高价值攻击面覆盖盲区提醒；
4. `cross_subdomain_transfer`（`v2` 新增）：将某子域已证实的漏洞模式、鉴权缺陷或技术栈弱点迁移到同任务其他相似资产；
5. `chain_gap_diagnosis`（`v2` 新增）：拆解高危组合链（如 SSRF→云元数据、弱凭据→后台 RCE）目前还差哪 1~2 块关键证据拼图；
6. `stalled_pivot_advice`（`v2` 新增）：对反复耗尽或停滞的意图给出明确换面突破口。

## 4. Pi 上下文压缩检查点（确定性抗衰减）

当 Pi Worker 对话长度触发压缩时，`bterx-bridge.mjs` 拦截 `session_before_compact` 并向本地 Go 桥接请求 `POST /checkpoint` → `buildPiCheckpoint(ts, intent, runDir)`：
- **严格隔离**：仅汇总当前意图及同资产锚定的 findings（≤15）、facts（≤20）、其他车道跨资产高杠杆线索（≤5）以及同资产 `briefs/asset_<id>.md` 尾部（≤2,000 字符）；`v2` 不再读取或注入 `WORKPAD.json`；
- 避免自由 LLM 总结造成多轮压缩事实失真。

## 5. 上下游依赖关系

- **上游**：`agent/worker.go`、`agent/worker_pi.go`、`agent/planner.go`、`db.ExplorationStore`、`db.AssetStore`
- **下游**：`agent/planner.go`（读取 `PLANNER_MEMO.md` 与 `dreamer_leads`）、`agent/worker.go`（读取 `briefs/`）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Planner 零工具三段备忘（`v2`） | `agent/planner_memo.go` | `plannerMemoMaxRunes`(600), `LoadPlannerMemo`, `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| 按资产跨轮简报与真实目录文件列表（`v2`） | `agent/asset_brief.go` | `LoadAssetBrief`, `AppendAssetBrief`, `listRunDirArtifacts`, `RenderAssetBriefsExcerpt`, `RecordIntentAssetBriefs` |
| Pi 确定性压缩检查点 | `agent/worker_pi.go` | `buildPiCheckpoint` |
| 按需机理知识库 | `agent/kb_query.go`, `agent/mechanism_cards.go`, `agent/pitfall_cards.go` | `NewKBQueryToolWithScope`, `MatchMechanismCardsWithScope` |
| 增强版后台 Dreamer 拼图（`v2.5` 单条过滤） | `server/dreamer.go`, `agent/dreamer.go` | `maybeTriggerDreamer` (`lastMaxFactID`), `truncateUTF8Bytes`, `buildDreamerSnapshotWithContext`, `Dreamer.Reflect`, `validateDreamerProposal` |
| 冷历史图快模型分批压缩（`v2.2`） | `agent/coldgraph.go`, `agent/compaction.go` | `coldGraph`, `Compactor` (`maxBlocksPerRun=6`, `blockTimeout=90s`) |

## 7. 关联约束与决策

- **关联不变量**：`INV-004`、`INV-005`、`INV-008`
- **关联决策**：[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)、[ADR-005](../decisions/ADR-005.md)、[ADR-006](../decisions/ADR-006.md)

## 8. 当前已知问题与待观测点（`v2`）

- 退役 `WORKPAD.json` 后 `briefs/asset_<id>.md`（含真实目录产物清单）在长跑续接中的充分性，以及增强版 Dreamer 3 类新提案在实战中的命中率，待 [EXP-002](../experiments/EXP-002-v1-vs-v2.md) 实测验证。
- `agent/playbook.go` 与 `agent/workpad.go` 仍保留用于历史兼容与测试，当前主链路均已切换退场。
