# CHG-028：修复 Challenger 停滞计数误清零与 4 项工具上下文/参数摩擦

- **日期**：2026-12-26
- **版本**：`design-v2.8.19`
- **分支**：`feat/v2.8-muteki-src-absorption`
- **触发来源**：蓝旭服务器 XBOW Run `#78829`（6h，`100/104` 题通过，加权分 `26,700 / 28,300 = 94.35%`）与 4 道未解题不限时复测 Run `#79202`（93m，1,550 次工具调用）全量遥测复盘。

---

## 一、原始需求与问题现象

项目负责人在复盘 XBOW 跑分日志后指令停掉 `#79202` 并先修复实跑暴露出的 5 项框架 Bug：

1. **`Challenger` 全程 `0` 触发**：即使单题不限时运行 93 分钟、累计 15 条意图与 18 条死胡同、0 漏洞，`barren_streak` 依然反复被清零，导致盲点破局官从未被唤醒。
2. **`list_untested_assets 需要任务上下文`（3+ 次）**：任务关闭资产覆盖度（`coverage_enabled=false`）时，`DropCoverageTools` 已从 Planner 移除 `list_untested_assets`，但随后 `newToolResolver` 从全局无任务 `domainReg`（`taskID=0, ts=nil`）将其重新注入回来，Planner 调用必报错。
3. **`Tool list_facts not found`（10+ 次）**：Worker 已移除 `list_facts`，但共享工具 `list_findings` / `node_detail` 描述与 `worker_pi.go` 收尾白名单仍残留 `list_facts` 引导，诱发 Worker 反复误调。
4. **`run_seconds` 超界硬拒（3 次）**：Planner 传入 `120` / `150` 秒被直接拒单，浪费规划轮次（同类 `check_in_minutes` 已在 `CHG-027` 改为夹紧）。
5. **`add_intent {"intents":[]}` 返回误导性 `summary 不能为空`（8 次）**：Planner 提交空数组 `intents: []` 时落入单条模式并报 `summary 不能为空`，导致连续重复提交空数组。

---

## 二、修改内容

| 文件 | 修改说明 |
|---|---|
| `db/graph_upgrades.go` | 重构 `isBreakthroughFactPayload()`：按子句（`\n` / `。` / `；` / `;`）切分，先剔除包含否定/失败/猜测/下一步/通道复核重述词的子句；通用类别词（`ssrf`/`sqli`/`lfi`/`ssti`/`绕过`/`提权` 等）必须在同一非否定子句内与确认动词共现才算突破原语，高置信结果短语与结构化字段（`breakthrough:true` / `primitive`）保持直通。 |
| `db/graph_upgrades_test.go` | 新增 `TestIsBreakthroughFactPayload`（12 组表驱动用例覆盖常规 403、负向探测含类别词、下一步计划、通道复核重述、混合多子句、明确突破与结构化字段）。 |
| `server/assembly.go`、`agent/planner.go`、`agent/mainagent.go`、`server/assembly_test.go` | `buildDomainReg` 排除强依赖任务上下文的 `list_untested_assets`；`Planner.Plan` 与 `MainAgent.Chat` 在 `AugmentTools` 之后再次执行 `DropCoverageTools` 兜底；新增 `TestBuildDomainRegExcludesTaskOnlyCoverageTool`。 |
| `agent/worker_pi.go`、`agent/tools.go` | 从 `isSettlementAllowedTool` 移除 `list_facts`；更新 `list_findings` 与 `node_detail` 工具描述去除对 Worker 不可用的 `list_facts` 引导（依赖 `INV-012` 开机代码即真相自动同步）。 |
| `agent/budget.go`、`agent/budget_test.go`、`agent/tools.go` | `NormalizeIntentBudget` 将正数越界 `run_seconds` 安全夹紧至 `[180, 3600]`（负数与非法 `budget_tier` 仍报错），同步更新 `add_intent` Schema 文案与 `TestNormalizeIntentBudget`。 |
| `agent/tools.go`、`agent/src_planner_funnel_test.go` | `add_intent` 与 `record_fact` 显式识别空数组 `intents: []` / `facts: []`，返回可操作的纠偏提示而非落入单条 `summary 不能为空`，并补充单测。 |

---

## 三、不变量核对与验证结果

- **不变量**：严格满足 `INV-001` ~ `INV-014`（无 Schema 破坏性变更，依赖 `INV-012` `SyncSystemTool` 自动同步系统工具描述）。
- **验证命令与结果（状态：`已通过测试`）**：
  - `go vet ./...` 与 `GOOS=linux GOARCH=amd64 go vet ./...`：0 警告通过；
  - 全新临时 PG 库 `go test -p 1 -race -count=1 ./db ./agent ./server`：`db`（20.8s）、`agent`（16.8s）、`server`（90.6s）全绿，0 failures、0 races；
  - `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.19' ./cmd/artex` 实机冒烟：`/` HTTP `200`、`/api/health` HTTP `200`。
- **回退方式**：`git revert <commit>` 或蓝旭切回 `artex.bak-pre-v2819` 备份二进制。
