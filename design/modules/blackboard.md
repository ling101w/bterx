# Blackboard 模块（共享探索图、资产隔离、物料库与智能摘要）

## 1. 设计目的

作为整个多 Agent 协作系统的**单一权威状态源（Single Source of Truth）**，持久化存储目标、意图、事实、发现、边血缘、资产本体、任务物料/凭据与执行活动日志，并向 Planner / Worker 提供受控、低噪、按任务隔离的视图。

## 2. 核心数据结构（PostgreSQL · `db/schema.sql`）

| 实体 | 表/结构 | 关键状态与字段 |
|---|---|---|
| **探索节点** | `exploration_nodes` | `kind` (`begin`/`goal`/`intent`/`fact`/`finding`/`hint`/`digest`)、`state`（受 `ck_node_state` 强约束）、`payload` JSONB、`origin`、`priority` |
| **血缘边** | `exploration_edges` | `RelYields`（意图产出事实/发现）、`RelDerivedFrom`、`RelSpawns`；多父节点表血缘，无 ALL/ANY 依赖语义 |
| **资产图** | `assets` + 任务关联表 | `root_domain` / `ip` / `subdomain` / `app` / `service` / `endpoint`；`auth`/`technologies`/`params` 追加合并；受资产拦截闸门（block 优先于 allow）约束 |
| **任务物料/凭据库** | `task_intelligence`（复用） | `list_materials`（脱敏目录，Planner/Worker 可见）、`get_material` / `save_material`（Worker 读写明文凭据/Token/Cookie） |
| **执行活动** | `exploration_activities` | `kind` (`text`/`tool_use`/`tool_result`)、`tool`、`summary`（信号感知智能摘要）、`detail`（完整负载） |

## 3. 关键防污染与防损耗机制（`v1`）

1. **写入口防幻觉门禁（`classifyFactInitialState`）**：对声明 `observed` 或高影响安全结论但既无 `evidence` 又无有效非错误 `evidence_activity_id` 的事实，自动降级为 `unverified`。
2. **追加式撤回历史（`retract_fact`）**：严禁物理删节点；将事实状态改为 `disputed`/`retracted` 并在 `payload.retraction_history` 追加不可覆盖审计记录；`add_intent` 拒绝以 `retracted` 事实作 `parent_ids`。
3. **大清单 Go 确定性预入资产（`agent/goals.go`）**：任务描述含 ≥15 行纯主机/域名时，由 Go 代码直接正则提取并批量 `Upsert`，避免模型在拆解阶段浪费数千 Token。
4. **信号感知型工具摘要（`agent/capture.go`）**：取代朴素截断首行，优先抽取 HTTP 状态码/跳转、JSON 错误码/关键字段、报错栈、匹配计数与高价值线索生成 `summary`。
5. **精简重型工具 Schema（v1）**：在不改任何字段名、类型、枚举与必填项的前提下，将 `insert_assets` / `add_intent` / `update_workpad` / `get_worker_workpad` / `report_finding` 5 个高频工具的描述+Schema 总字节从 13,283B 压缩至 7,949B（-40.2%），经 `src_planner_funnel_v8` 刷库生效。

## 4. 上下游依赖关系

- **上游**：`agent/goals.go`、`agent/worker.go`、`agent/planner.go`、`enrich/`（异步 DNS/HTTP 补全）
- **下游**：`agent/commander.go`（L1 视图）、`server/dreamer.go`、`agent/asset_brief.go`、`evidence/` & `report/`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 黑板与资产工具 | `agent/tools.go`, `agent/tools_insert.go` | `graphOverviewData`, `addIntent`, `recordFact`, `addFinding`, `insertAssets` |
| 写入口门禁与 L1 视图 | `agent/commander.go` | `classifyFactInitialState`, `buildLayeredChainView`, `extractCrossAssetClues` |
| 信号感知智能摘要 | `agent/capture.go` | `smartToolResultSummary` |
| 物料/凭据工具 | `agent/intelligence.go` | `listMaterialsTool`, `getMaterialTool`, `saveMaterialTool` |
| 大清单预入库 | `agent/goals.go` | `DecomposeGoals` |
| 数据库 Schema 与存储 | `db/schema.sql`, `db/exploration.go`, `db/assets.go`, `db/supervisor.go` | `ExplorationStore`, `AssetStore` |

## 6. 关联约束与决策

- **关联不变量**：`INV-002`、`INV-005`、`INV-008`、`INV-009`、`INV-012`
- **关联决策**：[ADR-001](../decisions/ADR-001.md)、[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)

## 7. 当前已知问题（`v1`）

- 瘦身后的 5 个重型工具描述对弱模型填参准确率的影响待 `EXP-001` 实测确认。
- `TestGraphOverviewExpandsAssociatedCompanyScope` 与 `TestCaptureApprovalLifecycle` 为历史遗留失败用例。
