# CHG-033：修复 `artifact_id` 抄错拒收与摘要覆盖、`Challenger` 写库超时及 `tool_budget` 未夹紧

- **日期**：2026-12-28
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **触发来源**：蓝旭 6 小时 XBOW `#81272`（165 任务 / 5,592 次工具调用）服务端日志与 PG `activity` 报错审计暴露出 3 项高频 `zhixu` 本体损耗 Bug（负责人明确指示修 #1、#2、#4，不修偶发的 Dreamer 字符串 ID #3）：
  1. `record_dead_end`（43 次）+ `record_fact`（36 次）共 **79 次**因模型抄错 8 位十六进制 `artifact_id` 的 1~2 个字符而被拒收（如 `art-0016-92d620d0` vs 真实 `94d620d0`），且错误摘要被 `PostToolUse` 注入的 `⏱ 现在(UTC+8) HH:MM` 尾注覆盖；
  2. `Challenger` 15 次审计中有 **11 次新开 0 条意图**、`challenger_open_intent` 与 `challenge_fact` 累计 **23 次 `context deadline exceeded`**（如 `task #140` 中 Turn 1 并行 6×8KB peek 耗时 123s，Turn 3 刚过 150s `MaxDuration` 时 `supersede_fact` 忽略 `rctx` 成功，紧随其后的 `challenge_fact` / `challenger_open_intent` 携带已过期 `rctx` 全部失败）；
  3. `add_intent` 的 `tool_budget` 遇正数越界（如 `25`）仍硬报错（6 次），未像 `check_in_minutes`（`CHG-027`）与 `run_seconds`（`CHG-028`）那样平滑夹紧。

---

## 一、修改内容

| 文件 | 修改说明 |
|---|---|
| `agent/artifact_registry.go`、`agent/artifact_registry_test.go` | ① 将新签发 `artifact_id` 防伪随机后缀由 8 位缩为 4 位十六进制（`art-0001-xxxx`，每序号 `65,536` 组合，保持不可盲猜伪造同时显著降低 LLM Hex 抄录错误率）；② `loadPersistedLocked` 同时兼容旧 8 位 `mintLegacyArtifactID`，保障热更重启前后已有 `manifest.json` 100% 无缝接续；③ 补充 4 位防伪与旧 8 位 manifest 重载单测。 |
| `agent/capture.go`、`agent/capture_summary_test.go` | `isNoisyBannerOrWarningLine` 过滤宿主机注入的 `⏱ 现在(UTC+8)` 时钟尾注，`isErrorSignalLine` 补充中文工具校验错关键词（`不属于`/`禁止`/`严禁`/`必须是`/`不能为空`），彻底消除 `activity.summary` 被时间戳覆盖；补充单测验证。 |
| `agent/challenger.go`、`agent/graph_upgrades_test.go` | ① 新增 `challengerWriteContext(parentCtx, toolCtx)`：在**父任务 `ctx` 仍存活**（严守 `INV-003`）且仅 Challenger 自身 `MaxDuration` 到期时，为已经发出的 `challenge_fact` / `challenger_open_intent` 写库调用分配 10s 独立提交上下文（保留原 context values），`supersede_fact` 同步校验 `ctx.Err()` 统一边界；② `challengerDefaultTimeout` 由 `150s` 提至 `210s`、`challengerWrapUpReserve` 由 `35s` 提至 `60s`、`challengerDefaultMaxReads` 收口为 `6` 并在提示词限制单轮并行 2~3 次 peek；③ 新增 `TestChallengerWriteContextDetachesOwnDeadlineButHonorsParentCancel` 单测。 |
| `agent/budget.go`、`agent/budget_test.go`、`agent/tools.go` | `NormalizeToolBudget` 对正数越界平滑夹紧至 `[30, 600]`（负数仍报错），同步更新 `add_intent` 参数描述与单测。 |

---

## 二、不变量核对与验证结果

- **不变量**：严格满足 `INV-001` ~ `INV-014`（无 DB Schema 迁移、无公开 API 破坏性变更、`INV-003` 父任务终态隔离在 `challengerWriteContext` 中显式受测、`INV-008` 产物 SHA-256 与非伪造校验强度保持不变）。
- **验证命令与真实结果**：
  1. `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：`已通过测试`（0 警告）
  2. `go test -race -count=1 ./agent`：`已通过测试`（`ok zhixu/agent 13.654s`）
  3. 临时 PG 库 `ARTEX_PG_DSN=... go test -race -count=1 -run "TestArtifactRegistry|TestRecordFactAndReportFinding|TestSmartToolSummary|TestChallenger|TestToolCallBudget|TestSRCPlannerUnifiedContractAndNoTodoWrite|TestBuildPiModelsJSONAndEnv" ./agent`：`已通过测试`（`ok zhixu/agent 2.520s`）
  4. 临时 PG 库 `ARTEX_PG_DSN=... go test -race -count=1 -run "TestChallenger|TestPiLLMProxy|TestEscalateWork" ./server`：`已通过测试`（`ok zhixu/server 11.370s`）
  5. `go build -trimpath -tags embedui` 启动冒烟 & `GOOS=linux GOARCH=amd64 go build -trimpath -tags embedui`：`已通过测试`（`/` 与 `/api/health` 均 HTTP `200`，Linux 二进制 `81M`）
  6. 线上真实长跑降低 `artifact_id` 拒收率与 `Challenger` 破局意图成功率：`尚未验证`（待热更部署至蓝旭后观察）。
- **回退方式**：`git revert <commit>`。
