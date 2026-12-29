# CHG-035：`graph_overview` 危级分布透明化、`list_findings` 筛选压缩与 `prove_goal` 危级/数量确定性硬闸门

- **日期**：2026-12-29
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「`https://artex.nenuctf.pw/function/tasks/detail/?id=169&tab=sessions` 早停了」「需要 改吧」

---

## 一、故障复盘（蓝旭 Task `#169` 早停根因）

Task `#169` 目标 `#20532` 为「在已登记的 2954 个目标（openai.com/openai.org 等 29 个根域/分组）范围内，挖掘出 100 个可核验的严重（Critical）漏洞」。在运行 14.8 小时后（`2026-12-29 07:17:20` 第 163 轮规划），任务共产出 `100` 条确认漏洞（**`critical=0`、`high=4`、`medium=77`、`low=19`**），仍有 492 个资产未锚定、4 个 Worker 正在健康推进，却被 Planner 拿着第 100 条 `medium` 洞 `#30077` 调用 `prove_goal` 直接结案，触发 `AbortGoalMet` 杀掉全部在跑 Worker。

4 个叠加根因：
1. `graph_overview` 仅输出 `findings_total` 裸总数、无 `findings_by_severity`，且 `finding_list` 剥离了 `severity` 字段，诱导 `PLANNER_MEMO` 长期跟踪 `findings 99/100`。
2. `list_findings` 不支持危级筛选且未截断单条超长摘要，100 条漏洞输出 122,734 字节单行 JSON 被截断落盘 `<persisted-output>`，Planner 无文件读工具无法盘点危级分布。
3. Planner 在思考中虽察觉「严格来说不满足 Critical」，但自我合理化将目标降格为「100 个漏洞」后提交 `prove_goal`。
4. 后端 `prove_goal` / `db.ProveGoal` 仅校验单个 `evidence_id` 是本任务 `confirmed` 的 `fact/finding`，未校验目标文本中的危级与数量门槛。

---

## 二、修改内容

| 文件 | 修改说明 |
|---|---|
| `agent/goal_gate.go` | 新增纯 Go 确定性危级归一化与目标门槛校验：① `normalizeFindingSeverity` / `severityRank` / `matchesSeverityFilter`（支持 `critical`/`high+`/`critical,high` 及中文危级）；② `isEligibleGoalFinding` 与 `summarizeFindingSeverities`（严格对齐 `db/goal_proof.go` `eligibleEvidenceSQL`，排除 `deterministic_reject`、`asset_note`、`asset_triage` 与非确认项，始终保留 `critical/high/medium/low` 键显式暴露 `0` 计数）；③ `parseGoalVulnRequirement` 精确解析目标文本中的漏洞数量与最低危级门槛（隔离 `2954 个目标`/`10 个接口` 等范围计数，支持 `高危及以上`/`中高危`/`不含低危` 等组合与否定语义，非漏洞目标零误杀）；④ `validateGoalProofRequirement` 在调用 `db.ProveGoal` 前确定性拦截达标数量不足或 `evidence_id` 危级不符的验收请求，回显真实危级分布。 |
| `agent/tools.go` | ① `graphOverviewData` 新增 `findings_by_severity`，将 `findings_total` 改为有效确认漏洞数，`finding_list` 保留 `severity` 并按 240 rune 截断摘要；② `listFindings` 保持数组返回兼容的同时新增可选 `severity` / `limit` 过滤，并将每条 `summary` 截断至 180 rune 防大任务刷屏截断；③ `proveGoal` 接入 `validateGoalProofRequirement` 并在工具描述中明确全部目标 `met` 将立即中止在跑 Worker 并结束任务。 |
| `agent/goal_gate_test.go` | 新增 `TestParseGoalVulnRequirement`（15 组中英文/范围数干扰/组合危级/否定词/非漏洞目标用例）与 `TestProveGoalRejectsUnmetSeverityCountAndSurfacesSeverityOverview`（PG 端到端复现 Task `#169` 场景，验证 `deterministic_reject` 排除、`graph_overview` 危级分布、`list_findings` 筛选与摘要压缩、及 `prove_goal` 拒收/达标放行全链路）。 |

---

## 三、不变量核对与验证结果

- **不变量**：严格遵守 `INV-002`（验收权限硬控制）、`INV-003`（终态保护）、`INV-009`（漏洞入库不阻塞，仅在目标验收阶段按目标硬指标把关）、`INV-012`（`SyncSystemTool` 代码即真相同步工具 Schema + `-tags embedui` 编译冒烟 HTTP `200`）。
- **验证状态**：
  - `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：`已通过测试`
  - 临时 PG `go test -race -count=1 ./agent ./db`：`已通过测试`
  - `-tags embedui` 本地临时 PG 启动验证 `/` 与 `/api/health` HTTP `200`：`已通过测试`
  - 蓝旭 `18919` 热更 `design-v2.8.24-chg035` 并撤销 Task `#169` Goal `#20532` 误验收恢复续跑：`已通过测试`（服务重启后 Planner 立即在首轮 `activity #950435` 读取 `findings_by_severity` 识别 `0 critical, 4 high, 77 medium, 19 low`，未触发误验收并进入正常规划）
- **回退方式**：`git revert <commit>`；蓝旭回切 `artex.bak-pre-chg035`。
