# CHG-001 借鉴 Ncode 落地 6 项低损耗工程改造（v1）

- **日期**：2026-12-16
- **类型**：架构与运行时体验优化
- **基础版本**：`baseline`
- **目标版本**：`v1`
- **关联决策**：[ADR-004](../decisions/ADR-004.md)
- **关联实验**：[EXP-001-baseline-vs-v1](../experiments/EXP-001-baseline-vs-v1.md)

## 1. 用户原始需求

在对比分析 `N0b1e6/Ncode` 架构并提炼出 6 项值得 BTERX 借鉴的优点（工具调用次数主预算+收尾宽限、Worker 单行进展直出、重型工具 Schema 瘦身、按资产跨轮简报+第 2 轮换面纪律、工具返回实时时钟戳、重启孤儿意图对账）后，用户明确批准：
> “改改改”（全部 6 项落地并部署到本机 `8787`）。

## 2. 修改前（`baseline`）vs 修改后（`v1`）

| 改造项 | 修改前（`baseline`） | 修改后（`v1`） |
|---|---|---|
| **#1 预算主控** | 纯墙钟超时（10m/20m/40m/60m）主控 | 工具调用次数主控（`quick: 60+8`, `standard: 120+10`, `deep: 200+10`, `endgame: 260+12`）；Pi 达主预算 `steer` 收尾，耗尽宽限 `ReasonMaxTurns` 中止；墙钟退居放宽后的安全兜底（`20m/40m/60m/90m`，显式 `run_seconds` 除外） |
| **#2 单行进展** | `running_intents` 无 Worker 进展一句话与最近工具名 | Worker 工具前附一句进展；`supervisor_probe` 实时捕获 `last_progress_note`（排除系统播报前缀）与 `last_tool` / `tool_budget` 并直出到 `graph_overview.running_intents` |
| **#3 Schema 瘦身** | 5 个高频工具 PG 实测 `desc+schema` 合计 **13,283B** | 字段/类型/枚举 100% 不变，精简冗长说明并经 `src_planner_funnel_v8` 刷库，PG 实测降至 **7,949B**（**-40.2% / -5,334B**） |
| **#4 资产跨轮简报 + 换面纪律** | 仅有单意图 `WORKPAD.json`，同资产跨意图无文件级交接 | 新增 `<taskDir>/briefs/asset_<id>.md`（原子写、12KB 尾截断）；轮末确定性从 facts/findings/`WORKPAD` 合成追加；下轮 Nonce 围栏注入尾部（同步进入 Pi 压缩检查点），同资产 ≥ 第 2 轮自动在 system 注入 `【第 N 轮换面纪律】` |
| **#5 工具实时时钟戳** | 仅系统提示词开头有静态启动时间 | `bterxPiBridgeJS` 在 `PostToolUse` 审计后为文本类 `tool_result` 末尾追加 `⏱ 现在(UTC+8) HH:MM`（不影响 DB 原始审计） |
| **#6 重启孤儿对账** | 重启直接 `ResetRunningIntents()` 全部回退 `open` | 重启先执行 `ReconcileZombieIntents(t, 0)`：已产出结论的孤儿直接收口 `done`，未产出的回退 `open` 并写审计日志；保留 `ResetRunningIntents()` 作时钟偏移兜底 |

## 3. 架构影响矩阵

| 模块 | 是否影响 | 具体改动文件与影响 |
|---|---|---|
| **Worker** | 是 | `agent/budget.go`、`agent/worker.go`、`agent/worker_pi.go`、`agent/asset_brief.go` |
| **Planner** | 是 | `agent/planner.go`、`agent/commander.go`、`agent/tools.go`（`running_intents` 扩展字段 + `add_intent` Schema 瘦身） |
| **Scheduler / Probe** | 是 | `server/supervisor_probe.go`、`server/engine.go`、`server/server.go`、`server/orchestration.go` |
| **Blackboard / Tools** | 是 | `agent/tools_insert.go`、`agent/workpad.go`、`agent/tools.go`（仅瘦身描述，表结构与入参契约零变化） |
| **Verification** | 否 | 保持不变 |
| **Guard / Intercept** | 否 | 保持不变（时钟戳仅在 `PostToolUse` 之后追加） |
| **DB Schema** | 否 | 零 DDL 变更；一次性迁移标志升级至 `v8`/`v6` |

## 4. 保持不变的部分

- 所有工具字段名、JSON 类型、枚举值、必填项与数据库表结构完全向后兼容。
- Planner 提示词总字符继续满足 `≤ 2,200` 字符单测硬约束。
- `IntentRunTimeout` 原行为及显式 `run_seconds` 覆盖语义不变。

## 5. 验证结果（真实记录）

- **单元测试 + `-race` 并发检查（临时 PG）**：**已通过**（`./agent` 与 `./server` 所有新增及回归测试 PASS）。
- **构建与部署（`-tags embedui`）**：**已通过**（`127.0.0.1:8787` 首页、任务页、`/api/health` 均返回 `200`；PG 三项迁移标志生效，5 工具字节实测由 `13,283B` 降至 `7,949B`）。
- **端到端 SRC 对照评测**：**尚未验证**（待执行 [EXP-001-baseline-vs-v1.md](../experiments/EXP-001-baseline-vs-v1.md)）。

## 6. 回退方案

- 整版回退：`git switch -c exp/from-baseline baseline` 即可从 `baseline` 无损重开，保留 `v1` 完整历史不删；
- 局部回调：6 项改动在代码上低耦合，可对任意单项开新分支单独调参或撤回。
