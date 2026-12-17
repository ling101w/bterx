# CHG-002 V2 架构升级：独立 Reviewer 验收、Planner 自定预算、退役 WORKPAD、增强 Dreamer 与 Goals 小工具化

- **日期**：2026-12-17
- **类型**：架构演进与减负重构
- **基础版本**：`v1`
- **目标版本**：`v2`（源码锚点 `871269a`）
- **关联决策**：[ADR-005](../decisions/ADR-005.md)
- **关联实验**：[EXP-002-v1-vs-v2](../experiments/EXP-002-v1-vs-v2.md)

## 1. 用户原始需求（来自 V1 两篇飞书文档划词批注与收敛确认）

1. 工具调用默认预算偏少，改为 **默认让 Planner 自主指定 `tool_budget`**，同时上调兜底档；
2. 验收（`prove_goal`）不能让 Planner 自己拍板关闭任务，在**最后 Planner 选择达到目标准备关任务时**引入独立 Reviewer，**只看黑板/资产/流量/轨迹做纯只读把关**（不是逐个漏洞 review）；
3. 已学 Ncode 边做边说 + 资产简报，**`WORKPAD.json` 彻底退役**；
4. **Dreamer 扩展更多只读高杠杆功能**（跨子域手法迁移、高危链缺口诊断、卡点资产破局）；
5. **`PLANNER_MEMO.md` 改为只总结「上轮留存重要点 + 本轮调度动作 + PARKED」**；
6. **Goals 改为提供小工具帮助操作，而不是框架硬编码前置写库**；
7. Pi RPC 与 Norma **双运行时均保留**，物料库保持 **按需可选**。

## 2. 修改前（`v1`）vs 修改后（`v2`）

| 改造项 | 修改前（`v1`） | 修改后（`v2`） |
|---|---|---|
| **#1 预算分配** | 仅靠固定档位（`60/120/200/260`），`add_intent` 未暴露 `tool_budget` | `add_intent` 显式暴露 `tool_budget`（30~600 次）由 Planner 按复杂度自定；省略时兜底档上调为 `80+10 / 180+15 / 300+15 / 400+20` |
| **#2 关任务/达标把关权** | Planner 自己调用 `prove_goal` 拍板关闭任务（裁判兼运动员） | Planner 准备关闭任务时仅能调用 `request_goal_review`（可选 `extra_evidence_ids`），直接 `prove_goal` 被硬拦截；由全新隔离的**纯只读独立 Reviewer**（硬禁 Bash/联网/`verify_poc`，仅查黑板、`list_untested_assets` 覆盖度、已录流量与轨迹，外加证据水位防拉锯）排他调用 `prove_goal` 或 `reject_goal_review` |
| **#3 `WORKPAD.json`** | 绑定 `update_workpad`/`get_worker_workpad`，占 2 个工具与强模型交接低可信区 | 彻底解绑退役；巡检全交 `last_progress_note`，跨轮全交 `briefs/`（新增自动列目录真实产物文件）+ `record_fact`，强模型接力仅留高可信客观终端证据 |
| **#4 Dreamer 合成** | 仅 3 类提案 + `fact`/`activity` 信源 | 扩展至 6 类提案（新增 `cross_subdomain_transfer`、`chain_gap_diagnosis`、`stalled_pivot_advice`）+ 注入 `asset` 与 `>=2` 轮卡点 `intent` 信源，保持无工具与逐字引用校验 |
| **#5 `PLANNER_MEMO.md`** | 上限 900 字，泛称“主线/全局踩坑/挂起项” | 上限压至 600 字，固定精简三段「上轮要点 / 本轮动作 / `PARKED:` 挂起行」，防多层套娃总结失真 |
| **#6 Goals 批量范围** | ≥15 行主机时 Go 在 LLM 运行前直接硬编码写库 | 改为 `parse_scope_targets`（只读预览）+ `batch_import_scope(exclude_hosts)`（可按约束排除禁止域）两个轻量小工具，由 Goals Agent 决定调用 |

## 3. 架构影响矩阵

| 模块 | 是否影响 | 具体改动文件 |
|---|---|---|
| **Reviewer（新）** | 新增 | `agent/reviewer.go`、`server/reviewer.go`、`server/task_llm.go`、`server/engine.go`、`server/manager.go`、`agent/promptcatalog.go`、`agent/toolcatalog.go` |
| **Planner** | 是 | `agent/planner.go`、`agent/planner_policy.go`、`agent/planner_memo.go`、`agent/tools.go` |
| **Worker** | 是 | `agent/budget.go`、`agent/worker.go`、`agent/worker_pi.go`、`agent/asset_brief.go`、`agent/tools_insert.go` |
| **Dreamer** | 是 | `agent/dreamer.go`、`server/dreamer.go` |
| **Goals** | 是 | `agent/goals.go`、`agent/toolcatalog.go` |
| **Migrations / DB** | 仅数据刷新 | `server/orchestration.go`（`src_planner_funnel_v10` / `planner_prompt_src_commander_v10` / `worker_prompt_compact_v7`，零 DDL 变更） |

## 4. 验证结果（真实记录）

- **单元测试 + `-race` 并发检查（临时 PG）**：**已通过**
  - `./agent`：`TestV2DreamerExpandedProposalsAndCitationVerification`、`TestV2GoalsHelperToolsWithExclusionsPG`、`TestV2PlannerExplicitToolBudgetAndIndependentReviewerContractPG`、`TestToolCallBudgetAndWallClockCeiling`、`TestSRCPlannerUnifiedContractAndNoTodoWrite`、`TestAssetBrief*`、`TestPiWorker*`、`TestSRCP2*` 全部 PASS。
  - `./server`：`TestGoalReviewAntiThrashingWatermarkPG`、`TestSupervisorProgressNoteLastToolAndBudget`、`TestReconcileZombieIntentsStartupPG`、`TestPiLLMProxy*` 全部 PASS。
- **构建与 `8787` 部署（`-tags embedui`）**：**已通过**
  - `GET /`、`GET /function/tasks/`、`GET /api/health` 均返回 `200`；
  - PG 确认 `reviewer` Agent 已更新为纯只读结案把关官，`tools` 表绑定严格符合预期（`update_workpad=[]`、`get_worker_workpad=[]`、`prove_goal=["reviewer"]`、`reject_goal_review=["reviewer"]`、`request_goal_review=["planner"]`、`parse_scope_targets=["goals"]`、`batch_import_scope=["goals"]`，且 `reviewer` 不含 `verify_poc`/`get_material`，含 `list_untested_assets`/`expand_digest`）。
- **端到端 SRC 对照评测**：**尚未验证**（见 [EXP-002-v1-vs-v2.md](../experiments/EXP-002-v1-vs-v2.md)）。

## 5. 回退方案

- 整版回退：`git switch -c exp/from-v1 v1` 即可无损回到 `v1`；
- 独立 Reviewer 紧急开关：设置环境变量 `ARTEX_INDEPENDENT_REVIEWER=0` 即可在不改代码下临时关闭强制独立验收。
