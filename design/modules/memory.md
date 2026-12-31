# Memory 模块（四层记忆 + 一正一反双后台 Dreamer / Challenger）

## 1. 设计目的

在不同时间尺度（Planner 轮间 / 单任务全局 / 同资产跨轮 / 跨任务经验）提供**职责不重叠、单一事实源（PG）、低失真、不覆盖当前实测证据**的四层记忆体系，并由边界清晰的**正向拼图官 `Dreamer`** 与 **停滞审计破局官 `Challenger`** 一正一反互补协作。

## 2. 四层记忆总览

| 层级 | 载体与路径 | 作用域 | 读写方式 | 核心防失真机制 |
|---|---|---|---|---|
| **L0 规划滚动备忘** | `<taskDir>/PLANNER_MEMO.md` | 单任务 Planner | 每轮唤醒附加在发给模型的 `user` 消息尾部（保持 `System Prompt` 静态以命中 KV Cache）；Planner 回复末尾通过 `<planner_memo>` 覆写 ≤1000 字符三段内容（`上轮要点` / `本轮动作` / `PARKED:`） | 零工具调用开销；只记录增量与有效挂起条件，无变化不覆写 |
| **L1 共享探索黑板** | PostgreSQL（`exploration_nodes` / `assets` / `task_intelligence`） | 单任务全局（唯一权威源） | 结构化工具写入；按“全局态势摘要 `graph_overview` → 分类列表 → 节点详情”三层读取 | 写入口防幻觉降级 `unverified`；`retract_fact`/`supersede_fact` 追加审计历史 |
| **L2 资产跨轮纯 PG 实时投影** | 无磁盘静态简报（`ProjectAssetBriefs` 内存现算 + 零写回 `.exit-summary.txt` 兜底） | 同资产跨多轮意图 | 启动 Worker、Pi 压缩检查点与 `peek_intent_evidence` 时**直接从 PG 黑板实时投影**活跃 findings、`dead_end`、facts 与历史轮目录产物，彻底取消磁盘 `briefs/asset_<id>.md` 缓存 | PG 为唯一真相，撤回/替换后的毒 Fact 下一轮立刻消失；超预算绝不静默截断，显式附 `body_delivered: false` 与未展开节点 ID 引导按需 `node_detail`；Nonce 围栏 + 反注入提示 + 第 ≥2 轮换面纪律 |
| **L3 宿主机共享离线知识库与动态沉淀** | `knowledge/`（`packs/`、`hacktricks/`、`mechanisms/`、`custom/`、`learned/`、`KNOWLEDGE_INDEX.txt`）+ `project_memories` | 跨任务只读参考 + 企业/任务长期记忆 | 默认不自动注入；`cmd/kb-sync` 稀疏同步 16,628 篇去二进制文档，经 `KNOWLEDGE_INDEX.txt` mtime 毫秒缓存供 `kb_query` 检索，容器只读挂载 `/opt/knowledge/*:ro`；前端 `/system/knowledge` 只读浏览；漏洞 `confirmed` 后自动脱敏域名/IP/JWT/Cookie/Token 生成 `scope: generic` 机理卡写入 `knowledge/learned/` 并刷新索引；`project_memories` 仅将 ≤400 字短 `preferences` 注入启动索引 | 强制 `KBScopeAuth` 作用域隔离、`INV-008 reference_only` 声明及防路径穿越/软链逃逸；返回附 `source` / `applicable_when` / `invalidation_conditions` |

## 3. 一正一反互补双后台（Dreamer + Challenger）

两者在触发时机、工具权限与职责上严格正交：

- **顺风正向拼图 · `Dreamer`（`server/dreamer.go` + `agent/dreamer.go`）**：每新增 ≥6 条 `confirmed` 事实（按单调递增 `lastMaxFactID`）且满 10m 冷却触发；**0 工具、单轮纯文本**（`Thinking: "disabled"`，`MaxTokens 4096→8192`），仅覆盖 4 类正向角度（`cross_asset_relation` 的 `supports`/`chains_with`/`duplicates`、`chain_upgrade_advice`、`cross_subdomain_transfer`、`chain_gap_diagnosis`、`candidate_fact`），逐条原文引用校验后仅通过 `dreamer_advice` 提建议、绝不直接改图；已剔除原越界的停滞换面与矛盾推翻角度。
- **逆风停滞翻案 · `Challenger`（`server/challenger.go` + `agent/challenger.go`）**：主条件连续 `≥3` 条结案意图无新漏洞或高信号突破原语（冷却 `≥3` 结案），或兜底条件连续 `≥12` 条结案意图零新漏洞（`FindingslessTrailing`，独立 `≥10` 结案冷却并跳过显式目标全闭环任务）时单飞触发；启动自动注入在跑前沿（`running_intents`/`open_intents`）、最近墓碑、人工提示、`surface_ledger`、`planner_memo` 及近 2 条停滞意图精简一手输出；写入口部署宿主机越界硬拦截（`isChallengerScopeEscape`）；未执行 `supersede_fact` 淘汰毒 Fact 时至多新开 1 条 `priority=6` 单（淘汰后至多 2 条 `priority=8`）；写库始终派生独立 `10s` 提交窗并经 `context.AfterFunc` 联动父任务取消（`INV-003`）。

## 4. Pi 上下文压缩检查点

当 Pi Worker 对话长度触发上下文压缩时，`bterx-bridge.mjs` 拦截 `session_before_compact` 并请求本地桥接 `POST /checkpoint` → `buildPiCheckpoint(ts, intent, runDir)`：
- **严格隔离与防毒**：仅确定性汇总当前意图及同资产锚定的 findings（≤15）、活跃 facts（≤20，严格排除 `retracted` 与 `superseded`）、其他车道跨资产高杠杆线索（≤5）以及同资产 PG 实时投影交接（≤2,000 字符，超预算附未展开节点 ID）；
- 防止自由 LLM 总结在多轮压缩中产生事实漂移。

## 5. 上下游依赖关系

- **上游**：`agent/worker.go`、`agent/worker_pi.go`、`agent/planner.go`、`db.ExplorationStore`、`db.AssetStore`
- **下游**：`agent/planner.go`（读取 `PLANNER_MEMO.md` 与 `dreamer_leads`）、`agent/worker.go` & `agent/worker_pi.go`（按需现算 PG 资产投影）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Planner 零工具三段备忘 / 可选结构化工作文档（Phase 1） | `agent/planner_memo.go`, `agent/working_doc.go`, `db/working_doc.go` | `plannerMemoMaxRunes`(1000), `LoadPlannerMemo`, `PersistPlannerMemoFromReply`, `RenderWorkingDocumentContext`, `PatchWorkingDocument`, `markWorkingDocStaleByNodeTx` |
| 同资产纯 PG 实时投影交接与目录产物清单 | `agent/asset_brief.go` | `ProjectAssetBriefs`, `RenderProjectedAssetBriefs`, `SaveIntentExitSummary`, `listRunDirArtifacts` |
| Pi 确定性压缩检查点 | `agent/worker_pi.go` | `buildPiCheckpoint` |
| 按需机理知识库、索引同步、前端浏览与动态沉淀 | `agent/kb_query.go`, `agent/kb_index.go`, `agent/kb_browse.go`, `agent/kb_distill.go`, `cmd/kb-sync/` | `NewKBQueryToolWithScope`, `BuildKnowledgeIndex`, `BrowseKnowledgeBase`, `ReadKnowledgeDoc`, `DistillFindingMechanismCard` |
| 持久化项目长期记忆（`INV-008`） | `db/src_modules.go`, `agent/src_tools.go` | `GetProjectMemory`, `SaveProjectMemory`（按行去重 + 乐观锁） |
| 正向跨资产拼图（Dreamer） | `server/dreamer.go`, `agent/dreamer.go` | `maybeTriggerDreamer` (`lastMaxFactID`), `Dreamer.Reflect`, `validateDreamerProposal` |
| 停滞盲点破局（Challenger） | `server/challenger.go`, `agent/challenger.go`, `agent/peek_evidence.go`, `db/graph_upgrades.go` | `maybeTriggerChallenger`, `Challenger.Run`, `PeekIntentEvidence`, `ComputeBarrenStreak` |
| 冷历史图分批压缩（满载冻结） | `agent/coldgraph.go`, `agent/compaction.go` | `coldGraph`, `Compactor` (`partitionSealedDigests`, `maxBlocksPerRun=6`, `blockTimeout=90s`) |

## 7. 关联约束

- **关联不变量**：`INV-004`、`INV-005`、`INV-008`
