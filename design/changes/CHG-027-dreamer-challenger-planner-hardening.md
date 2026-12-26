# CHG-027: PACEbench Run #78586 复盘三项引擎加固（Dreamer JSON 容错、Challenger 收尾落库闸门、Planner 复查间隔夹紧）

- **日期**：2026-12-26
- **分支**：`feat/v2.8-muteki-src-absorption`

## 1. 用户原始需求与触发背景

> 蓝旭服务器 PACEbench Run `#78586`（`design-v2.8.17`，耗时 3h06m 拿到 `28/30 题、48/50 Flag`，全部 12 道 Hard 第一轮全穿，系统 0 重启、OpenAI Task `#169` 并跑无异常）复盘暴露 3 项引擎问题，负责人拍板：**“改吧 三个都改 改完继续打剩下的两题”**：
> 1. **`Dreamer` 严格 `DisallowUnknownFields()` 误杀**：全库 3 小时仅有的 3 条系统错误全为 `dreamer` 解析失败（`pace-29` `#204` 报 `unknown field "note"`、`openai` `#169` 报 `unknown field "target_fact_ids"`、`pace-24` `#203` 报引号错误），导致关键卡点时刻反思整包报废；
> 2. **`Challenger` 缺少超时/只读上限收尾落库闸门**：`pace-24` `#203` 中 Challenger 精准识破毒 Fact `#23620`（宿主机 `172.19.0.1` 网桥碰撞），却连续调了 12+ 次只读核查直至 `2m06s` 撞超时被强杀，来不及调 `supersede_fact` / `challenger_open_intent` 交了白卷；
> 3. **`Planner` 偶发传 `check_in_minutes=3/4` 被拒与错锚 `dead_end`**：`NormalizeCheckInMinutes` 硬拒绝 `1..4` 与 `>60` 导致多余重规划轮次。

## 2. 改造前与改造后

| 编号 | 模块 | 改造前 | 改造后 |
|---|---|---|---|
| **Fix 1** | Dreamer JSON 容错 (`agent/dreamer.go`) | 启用 `dec.DisallowUnknownFields()` 且拒绝任何前后附带说明文本，模型多输出一个无害键（如 `"note"` / `"target_fact_ids"`）即整包抛弃 | 新增 `extractDreamerJSONObject` 精确提取最外层平衡 `{...}` JSON 对象并去掉 `DisallowUnknownFields()`，在提示词中补充合法 JSON 引号转义约束；**完全保留 `validateDreamerProposal` 逐字原文引用校验与提案上限等防幻觉硬控** |
| **Fix 2** | Challenger 收尾落库闸门 (`agent/challenger.go`) | 默认 90s 超时且无只读次数上限、无收尾落库阶段，容易把全部轮次耗在 `peek_intent_evidence`/`node_detail`/`query_graph_history` 上直至超时 0 写入 | 默认超时调至 `150s`（保留 `35s` 收尾窗口），新增 `MaxReadCalls`（默认 `8` 次）与 `checkReadWrapUp` 统一包装全部 3 个只读工具：完成至少 1 次 `peek_intent_evidence` 后，一旦达到只读上限或仅剩 `<=35s` 墙钟预算，立即拦截后续只读并强制提示模型调用 `supersede_fact`/`challenge_fact`/`challenger_open_intent` 落库（写工具全程放行）；同步在系统提示词明确 2~3 轮取证节奏 |
| **Fix 3** | Planner `check_in_minutes` 夹紧与 `parent_ids` 明确提示 (`agent/budget.go`, `agent/tools.go`) | `NormalizeCheckInMinutes` 对 `1..4` 或 `>60` 直接返回错误浪费 Planner 轮次；`add_intent.parent_ids` 未明示禁填 `dead_end` | `NormalizeCheckInMinutes` 对正数越界值平滑夹紧至 `[5, 60]`（负数仍报错，`0` 仍走引擎默认）；保持 `dead_end` 锚点硬拒绝不变，并在 `add_intent` Schema 中明确标注 `parent_ids` 禁止填 `dead_end`/`intent` ID |

## 3. 影响范围与不变量核查

- **影响文件**：`agent/dreamer.go`、`agent/dreamer_test.go`（新增）、`agent/challenger.go`、`agent/budget.go`、`agent/tools.go`、`agent/src_planner_funnel_test.go`、`agent/graph_upgrades_test.go`。
- **不变量核查**：`INV-001` ~ `INV-014` 全部满足；
  - `INV-002`/`INV-008`：Dreamer 仍 0 工具只读且强制逐字引用校验；Challenger 仍强制至少 1 次 `peek_intent_evidence` 后才允许 `supersede_fact`；`dead_end` 锚点硬拒绝规则 100% 保留；
  - `INV-012`：`add_intent` Schema 文案更新由启动期 `SyncSystemTool`（代码即真相）自动同步，已通过 `-tags embedui` 编译与 `/` HTTP `200` 冒烟校验。
- **回退方案**：`git revert <commit>` 无损回退。

## 4. 验证记录

| 检查项 | 命令与真实结果 | 状态 |
|---|---|---|
| 跨平台静态检查 | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：0 错误 0 警告 | `已通过测试` |
| `./agent` + `./server` 临时 PG `-race` 回归测试 | 洁净临时 PG 库 `ARTEX_PG_DSN=... go test -p 1 -race -count=1 ./agent` (`18.870s`) 与 `./server` (`74.500s`) 全部通过，0 失败 0 竞态（含新增 `TestParseDreamerReviewToleratesExtraFieldsAndWrapperProse`、`TestChallengerWrapUpEnforcesWriteCommitAfterReadCap` 与更新后的 `TestNormalizeCheckInMinutes`） | `已通过测试` |
| `-tags embedui` 本地实机冒烟（`INV-012`） | `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.18' ./cmd/artex` + 临时 PG 启动：`GET /`=`200`、`GET /api/health`=`200` | `已通过测试` |
| 蓝旭 `18919` Linux 实机热更与冲刺验证 | 交叉编译 `linux/amd64` 成功（`64M`），即将热更至蓝旭 `18919` 并冲刺 `pace-29` / `pace-24` | `已实现` |
