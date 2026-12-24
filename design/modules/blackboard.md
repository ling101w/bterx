# Blackboard 模块（共享探索图、资产台账、可选物料库与活动摘要）

## 1. 设计目的

作为整个多 Agent 协作系统的**单一权威状态源（Single Source of Truth）**，持久化存储目标、意图、事实、漏洞发现、血缘边、资产台账、授权范围、可选任务物料/凭据与执行活动日志，并向 Planner 与 Worker 提供按任务隔离、低噪且可逐级下钻的视图。

## 2. 核心数据结构（PostgreSQL · `db/schema.sql`）

| 实体 | 数据表 | 用途与关键字段 |
|---|---|---|
| **探索节点** | `exploration_nodes` | 承载探索图中的各类节点：`kind`（`begin` / `goal` / `intent` / `fact` / `finding` / `hint` / `digest` / `dead_end`）、强约束状态 `state`（`ck_node_state`，含 `superseded`）、全生命周期 `coverage_key`、`expected_observable` / `stop_condition`、单调递增 `graph_seq`、JSONB `payload`、`origin`、`priority` |
| **血缘边** | `exploration_edges` | 记录节点间因果来源：`RelYields`（意图产出事实/发现）、`RelDerivedFrom`、`RelSpawns`、`RelSupersedes`（盲点破局淘汰旧 Fact 的因果替换边） |
| **SRC 协同台账（v2.8 新增 13 表）** | `task_identities` / `task_mutators` / `coverage_items` / `target_blockers` / `object_experiments` / `project_memories` / `finding_report_versions` / `finding_submissions` / `finding_platform_feedback` / `workbench_suggestions` / `workbench_todos` / `asset_monitors` / `asset_monitor_runs` | 承载密封多身份保险箱、动态加签器、细粒度覆盖率（导入流量强制降级 `claimed`、禁止冒充 `verified`）与环境阻塞项、活体测试对象 `fencing_token` 互斥租约与恢复账本、`INV-008 reference_only` 项目长期记忆、报告版本冻结与平台反馈台账、人机建议/待办及持续 ASM 监控 |
| **资产台账与授权范围** | `assets` + `task_scope` | **资产台账 + 测试边界管理**：`assets` 按层级（`root_domain` / `ip` / `subdomain` / `app` / `service` / `endpoint`）记录探测到的资产，新发现的指纹（`technologies`）、鉴权信息（`auth`）和参数（`params`）自动追加合并而不覆盖旧记录；多任务共享资产总表，通过 `task_scope` 标记“哪些资产属于当前任务的授权范围”（支持 `list_untested_assets` 查漏补缺）；写入与执行前统一经过**资产拦截闸门（`block` 优先于 `allow`）**，只要命中全局或任务级禁测黑名单即硬拦截，防止越界扫测 |
| **可选物料/凭据库** | `task_intelligence` | 面向多账号越权、跨子域复测等需要共享凭据的场景按需使用：`list_materials` 提供脱敏目录（Planner/Worker 可见），`get_material` / `save_material` 供 Worker 读写明文 Token/Cookie/账号 |
| **执行活动轨迹** | `exploration_activities` | 记录每个 Agent 的逐步执行日志：`kind`（`text` / `tool_use` / `tool_result`）、`tool`、`summary`（≤200 字信号感知摘要）、`detail`（完整原始输出） |

## 3. 核心防污染与低噪检索机制

1. **不可伪造证据溯源（`agent/artifact_registry.go`）与写入口防幻觉门禁（`classifyFactInitialState`）**：宿主机为每次真实工具输出签发带随机 Nonce 的 `artifact_id` 并强校验 `traffic_id`（拦截 0 字节及自报类产物）；`report_finding` / `record_fact` 必须实引真实输出，缺有效证据的高影响结论自动降级为 `unverified`。
2. **探索图 6 项治理（`design-v2.8.0-6a2f16b`）**：全生命周期 `coverage_key` 去重（支持带 `reopen_reason` + 新上游证据重开）、`expected_observable`/`stop_condition` 语义契约、`dead_end` 独立节点隔离、`supersedes` 因果替换边、`graph_seq` 增量投喂与 24 KB 有界分页查询。
3. **追加式撤回与淘汰审计（`retract_fact` / `supersede_fact`）**：不物理删除错误事实节点，而是将其置为 `disputed` / `retracted` / `superseded` 并追加审计历史；后续 `add_intent` 拒绝以已撤回事实作为 `parent_ids`。
3. **Goals 轻量范围导入小工具（`agent/goals.go`）**：由 Goals Agent 按需调用两个小工具完成大清单解析与约束过滤：
   - `parse_scope_targets`：只读预览批量域名/IP/CIDR 及文本中的排除语句；
   - `batch_import_scope(exclude_hosts)`：理解禁测范围等语义约束后一次批量入库并自动排除禁测主机。
4. **信号感知型活动摘要（`agent/capture.go` · `smartToolSummary`）**：
   - **何时触发**：Worker 每执行完一次工具调用、向数据库 `exploration_activities` 写入记录时自动运行，仅用于生成该步骤不超过 200 字的 `summary` 字段，**不会截断或修改 Worker 自己看到的原始结果**；
   - **消费场景**：前端任务轨迹列表单行预览、Planner 调 `get_worker_trace(intent_id)` 查看 Worker 动作流、以及事后排查检索；
   - **抽取策略**：跳过工具 Banner 与无关警告，优先提取 HTTP 状态码/跳转、JSON 错误码/关键字段、报错栈、匹配计数等高价值信号。
5. **同源漏洞非阻塞软提醒（`agent/finding_dedup_hint.go`）**：`report_finding` 落库后运行 `detectSameOriginFindingHint`，若检测到本任务已存在同源 IP/端点的同类漏洞，仅返回非阻塞的 `possible_same_origin_hint` 提醒 Worker 合并登记，绝不阻断入库。
6. **最小权限工具绑定**：
   - Planner 仅拥有只读态势/轨迹检索工具（含 `get_worker_trace` / `search_all_worker_traces`）、调度控制工具、`retract_fact`、`record_asset_note` 与 `prove_goal`，不暴露执行类或 `report_finding` 工具；
   - Worker 拥有本地执行工具与黑板写回工具（`insert_assets` / `record_fact` / `report_finding` / 可选 `save_material`），工具参数保持紧凑以降低选型损耗。

## 4. 上下游依赖关系

- **上游**：`agent/goals.go`、`agent/worker.go`、`agent/planner.go`、`enrich/`（异步 DNS/HTTP 补全）
- **下游**：`agent/commander.go`（全局态势视图构建）、`server/dreamer.go`、`agent/asset_brief.go`、`evidence/` & `report/`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 黑板、资产与轨迹检索工具 | `agent/tools.go`, `agent/tools_insert.go` | `graphOverviewData`, `get_worker_trace`, `addIntent`, `recordFact`, `addFinding`, `insertAssets` |
| 写入口门禁与态势分层视图 | `agent/commander.go` | `classifyFactInitialState`, `buildLayeredChainView`, `extractCrossAssetClues` |
| 信号感知活动摘要 | `agent/capture.go` | `smartToolSummary` |
| 可选物料/凭据工具 | `agent/intelligence.go` | `listMaterialsTool`, `getMaterialTool`, `saveMaterialTool` |
| Goals 范围解析与批量入库 | `agent/goals.go` | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| 数据库 Schema 与资产拦截闸门 | `db/schema.sql`, `db/exploration.go`, `db/assets.go` | `ExplorationStore`, `AssetStore`, `EvaluateAssetGate` |

## 6. 关联约束

- **关联不变量**：`INV-002`、`INV-003`、`INV-005`、`INV-008`、`INV-009`、`INV-012`
