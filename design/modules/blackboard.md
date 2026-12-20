# Blackboard 模块（共享探索图、资产隔离、可选物料库与智能摘要）

## 1. 设计目的

作为整个多 Agent 协作系统的**单一权威状态源（Single Source of Truth）**，持久化存储目标、意图、事实、发现、边血缘、资产本体、可选任务物料/凭据与执行活动日志，并向 Planner / Worker / Reviewer 提供受控、低噪、按任务隔离的视图。

## 2. 核心数据结构（PostgreSQL · `db/schema.sql`）

| 实体 | 表/结构 | 关键状态与字段 |
|---|---|---|
| **探索节点** | `exploration_nodes` | `kind` (`begin`/`goal`/`intent`/`fact`/`finding`/`hint`/`digest`)、`state`（受 `ck_node_state` 强约束）、`payload` JSONB、`origin`、`priority` |
| **血缘边** | `exploration_edges` | `RelYields`（意图产出事实/发现）、`RelDerivedFrom`、`RelSpawns`；多父节点表血缘，无 ALL/ANY 依赖语义 |
| **资产图** | `assets` + `task_scope` | `root_domain` / `ip` / `subdomain` / `app` / `service` / `endpoint`；`auth`/`technologies`/`params` 追加合并；受资产拦截闸门（block 优先于 allow）约束；`task_scope.source` 受 `("agent","auto","user")` 约束 |
| **可选物料/凭据库** | `task_intelligence`（复用） | **按需可选**（多账号越权/跨子域复测场景使用）：`list_materials`（脱敏目录，Planner/Worker 可见）、`get_material` / `save_material`（Worker 读写明文凭据/Token/Cookie） |
| **执行活动** | `exploration_activities` | `kind` (`text`/`tool_use`/`tool_result`)、`tool`、`summary`（信号感知智能摘要）、`detail`（完整负载） |

## 3. 关键防污染与防损耗机制（`v2`）

1. **写入口防幻觉门禁（`classifyFactInitialState`）**：对声明 `observed` 或高影响安全结论但既无 `evidence` 又无有效非错误 `evidence_activity_id` 的事实，自动降级为 `unverified`。
2. **追加式撤回历史（`retract_fact`）**：严禁物理删节点；将事实状态改为 `disputed`/`retracted` 并在 `payload.retraction_history` 追加不可覆盖审计记录；`add_intent` 拒绝以 `retracted` 事实作 `parent_ids`。
3. **Goals 轻量小工具按需入库（`agent/goals.go` · `v2` 改造）**：取消此前 Go 抢跑强制预写入，改为向 Goals Agent 提供两个轻量小工具：
   - `parse_scope_targets`（只读预览批量域名/IP/CIDR 及抽取任务描述中的排除/限制语句）；
   - `batch_import_scope(exclude_hosts)`（由 Goals Agent 先理解“禁止测试某域”等语义约束后，按需一次批量入库并显式排除禁测主机）。
4. **信号感知型工具摘要（`agent/capture.go`）**：取代朴素截断首行，优先抽取 HTTP 状态码/跳转、JSON 错误码/关键字段、报错栈、匹配计数与高价值线索生成 `summary`。
5. **精简工具集与权限隔离（`design-v2.4` · `src_planner_funnel_v12`）**：
   - 彻底从 `/system/tools/` 清理并停种 17 条退役/冗余内置工具（7 个空绑定退役工具 + 2 个 `chain_review_*` + 7 个旧双头 `supervisor_*` + 与 `save_material` 重复的 `record_intelligence`）；
   - 清除 `planner` 的 4 个 DB 无效绑定（`report_finding` / `add_company_scope` / `add_task_scope` / `get_finding_traffic`），从 `worker` 解绑 `search_all_worker_traces` 与 `record_intelligence`，`prove_goal` 归属 `["planner"]`；
   - `report_finding` 落库后运行非阻塞 `detectSameOriginFindingHint`（[agent/finding_dedup_hint.go](../../agent/finding_dedup_hint.go)），命中同源 IP/端点时返回 `possible_same_origin_hint` 软提醒；
   - 保留 `v1` 对重型工具 Schema 的瘦身与 `add_intent` 自主 `tool_budget`（30~600）。

## 4. 上下游依赖关系

- **上游**：`agent/goals.go`、`agent/worker.go`、`agent/planner.go`、`enrich/`（异步 DNS/HTTP 补全）
- **下游**：`agent/commander.go`（L1 视图）、`server/dreamer.go`、`agent/asset_brief.go`、`evidence/` & `report/`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 黑板与资产工具 | `agent/tools.go`, `agent/tools_insert.go` | `graphOverviewData`, `addIntent`, `recordFact`, `addFinding`, `insertAssets` |
| 写入口门禁与 L1 视图 | `agent/commander.go` | `classifyFactInitialState`, `buildLayeredChainView`, `extractCrossAssetClues` |
| 信号感知智能摘要 | `agent/capture.go` | `smartToolResultSummary` |
| 可选物料/凭据工具 | `agent/intelligence.go` | `listMaterialsTool`, `getMaterialTool`, `saveMaterialTool` |
| Goals 轻量目标解析与批量入库工具（`v2`） | `agent/goals.go` | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| 数据库 Schema 与存储 | `db/schema.sql`, `db/exploration.go`, `db/assets.go`, `db/supervisor.go` | `ExplorationStore`, `AssetStore` |

## 6. 关联约束与决策

- **关联不变量**：`INV-002`、`INV-003`、`INV-005`、`INV-008`、`INV-009`、`INV-012`
- **关联决策**：[ADR-001](../decisions/ADR-001.md)、[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)、[ADR-005](../decisions/ADR-005.md)、[ADR-006](../decisions/ADR-006.md)

## 7. 当前已知问题（`v2`）

- 瘦身后的高频工具描述与 `Goals` 新小工具在多样化任务描述下的调用稳定性待 [EXP-002](../experiments/EXP-002-v1-vs-v2.md) 持续观察。
- `TestGraphOverviewExpandsAssociatedCompanyScope` 与 `TestCaptureApprovalLifecycle` 为历史遗留失败用例。
