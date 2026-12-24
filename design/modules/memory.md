# Memory 模块（五层记忆、资产简报、知识库与后台 Dreamer）

## 1. 设计目的

在不同时间尺度（Planner 轮间 / 单任务全局 / 同资产跨轮 / 跨任务经验）提供**职责不重叠、低失真、不覆盖当前实测证据**的五层记忆体系，解决长任务上下文衰减、跨轮重复踩坑与主观幻觉污染下游的问题。

## 2. 五层记忆总览

| 层级 | 载体与路径 | 作用域 | 读写方式 | 核心防失真机制 |
|---|---|---|---|---|
| **L0 规划滚动备忘** | `<taskDir>/PLANNER_MEMO.md` | 单任务 Planner | 每轮唤醒附加在发给模型的 `user` 消息尾部（保持 `System Prompt` 静态以命中 KV Cache）；Planner 回复末尾通过 `<planner_memo>` 覆写 ≤600 字符三段内容（`上轮要点` / `本轮动作` / `PARKED:`） | 零工具调用开销；只记录增量与有效挂起条件，无变化不覆写 |
| **L1 共享探索黑板** | PostgreSQL（`exploration_nodes` / `assets` / `task_intelligence`） | 单任务全局（权威源） | 结构化工具写入；按“全局态势摘要 `graph_overview` → 分类列表 → 节点详情”三层读取 | 写入口防幻觉降级 `unverified`；`retract_fact` 追加审计历史 |
| **L2 资产跨轮实时投影** | PG 实时投影（`ProjectAssetBriefs`）+ 派生覆盖快照 `<taskDir>/briefs/asset_<id>.md` | 同资产跨多轮意图 | 启动 Worker 与 Pi 压缩检查点时**实时从 PG 黑板投影**活跃 findings、`dead_end`、facts 与历史轮目录产物，立即剔除 `retracted`/`superseded` 节点；轮末覆盖刷新磁盘派生快照（不再追加写死） | 彻底杜绝撤回/替换后的毒 Fact 在旧简报残留；超预算绝不静默截断，显式附 `body_delivered: false` 与未展开节点 ID 引导按需 `node_detail`；Nonce 围栏 + 反注入提示 + 第 ≥2 轮换面纪律 |
| **L3 宿主机共享离线知识库与动态沉淀** | `knowledge/`（`packs/`、`hacktricks/`、`mechanisms/`、`custom/`、`learned/`、`KNOWLEDGE_INDEX.txt`）+ `project_memories` | 跨任务只读参考 + 企业/任务长期记忆 | 默认不自动注入；`cmd/kb-sync` 稀疏同步 16,628 篇去二进制文档，经 `KNOWLEDGE_INDEX.txt` mtime 毫秒缓存供 `kb_query` 检索，容器只读挂载 `/opt/knowledge/*:ro`；前端 `/system/knowledge` 只读浏览；漏洞 `confirmed` 后自动脱敏域名/IP/JWT/Cookie/Token 生成 `scope: generic` 机理卡写入 `knowledge/learned/` 并刷新索引；`project_memories` 仅将 ≤400 字短 `preferences` 注入启动索引 | 强制 `KBScopeAuth` 作用域隔离、`INV-008 reference_only` 声明及防路径穿越/软链逃逸；返回附 `source` / `applicable_when` / `invalidation_conditions` |
| **L4 后台 Dreamer 跨资产拼图** | `server/dreamer.go` + `agent/dreamer.go` | 单任务跨资产/跨子域关联 | 每新增 ≥6 条 `confirmed` 事实（按单调递增 `lastMaxFactID` 计数）且满 10m 冷却触发；使用 `Thinking: "disabled"` + `MaxTokens 4096→8192` 阶梯防思考截断 | 无工具只读分析 + `truncateUTF8Bytes` 安全截断 + 逐条原文引用校验（单条瑕疵仅跳过该条，不整包作废） |

## 3. 后台 Dreamer（6 类只读提案）

Dreamer 保持**低频触发、零工具调用、逐条原文引用校验（`validateDreamerProposal`）**边界，读取探索事实、资产与意图只读快照，单次输出不超过 3 条建议，覆盖 6 类提案：

1. `cross_asset_chain`：跨资产多步组合攻击链线索；
2. `contradiction`：已有事实或结论之间的客观矛盾巡检；
3. `coverage_gap`：高价值攻击面覆盖盲区提醒；
4. `cross_subdomain_transfer`：将某子域已证实的漏洞模式、鉴权缺陷或框架弱点迁移到同任务相似资产；
5. `chain_gap_diagnosis`：拆解高危组合链（如 SSRF→云元数据、弱凭据→后台 RCE）尚缺的 1~2 块关键证据拼图；
6. `stalled_pivot_advice`：对反复耗尽或停滞的意图给出明确换面突破口。

## 4. Pi 上下文压缩检查点

当 Pi Worker 对话长度触发上下文压缩时，`bterx-bridge.mjs` 拦截 `session_before_compact` 并请求本地桥接 `POST /checkpoint` → `buildPiCheckpoint(ts, intent, runDir)`：
- **严格隔离与防毒**：仅确定性汇总当前意图及同资产锚定的 findings（≤15）、活跃 facts（≤20，严格排除 `retracted` 与 `superseded`）、其他车道跨资产高杠杆线索（≤5）以及同资产 PG 实时投影交接（≤2,000 字符，超预算附未展开节点 ID）；
- 防止自由 LLM 总结在多轮压缩中产生事实漂移。

## 5. 上下游依赖关系

- **上游**：`agent/worker.go`、`agent/worker_pi.go`、`agent/planner.go`、`db.ExplorationStore`、`db.AssetStore`
- **下游**：`agent/planner.go`（读取 `PLANNER_MEMO.md` 与 `dreamer_leads`）、`agent/worker.go`（读取 `briefs/`）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Planner 零工具三段备忘 | `agent/planner_memo.go` | `plannerMemoMaxRunes`(600), `LoadPlannerMemo`, `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| 同资产 PG 实时投影交接与目录产物清单 | `agent/asset_brief.go` | `ProjectAssetBriefs`, `RenderProjectedAssetBriefs`, `WriteAssetBriefSnapshot`, `listRunDirArtifacts`, `RecordIntentAssetBriefs` |
| Pi 确定性压缩检查点 | `agent/worker_pi.go` | `buildPiCheckpoint` |
| 按需机理知识库、索引同步、前端浏览与动态沉淀 | `agent/kb_query.go`, `agent/kb_index.go`, `agent/kb_browse.go`, `agent/kb_distill.go`, `cmd/kb-sync/` | `NewKBQueryToolWithScope`, `BuildKnowledgeIndex`, `BrowseKnowledgeBase`, `ReadKnowledgeDoc`, `DistillFindingMechanismCard` |
| 持久化项目长期记忆（`INV-008`） | `db/src_modules.go`, `agent/src_tools.go` | `GetProjectMemory`, `SaveProjectMemory`（按行去重 + 乐观锁） |
| 后台 Dreamer 拼图 | `server/dreamer.go`, `agent/dreamer.go` | `maybeTriggerDreamer` (`lastMaxFactID`), `truncateUTF8Bytes`, `buildDreamerSnapshotWithContext`, `Dreamer.Reflect`, `validateDreamerProposal` |
| 冷历史图分批压缩 | `agent/coldgraph.go`, `agent/compaction.go` | `coldGraph`, `Compactor` (`maxBlocksPerRun=6`, `blockTimeout=90s`) |

## 7. 关联约束

- **关联不变量**：`INV-004`、`INV-005`、`INV-008`
