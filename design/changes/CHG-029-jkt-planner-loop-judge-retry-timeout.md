# CHG-029：消除 Planner 跨轮早停死循环、4 分钟硬超时与主审 LLM 格式退化

- **日期**：2026-12-26
- **版本**：`design-v2.8.20`
- **分支**：`feat/v2.8-muteki-src-absorption`
- **触发来源**：`jkt-236` 实例 Task `#2`（31.5 小时实跑）遥测复盘发现 3 项高频损耗：
  1. `reject_premature_stop` 累计触发 **69 次**（其中 **63 次**卡在同一未测资产 + 3 个旧 `exhausted` 意图，导致凌晨 `06:00–09:00` 连续 3+ 小时 `wk_tools=0` 空转）；
  2. `Planner.Plan()` 硬编码 `4*time.Minute` 忽略 `agents.planner.run_seconds` 配置，导致 **22 次** `context_deadline_exceeded`（单小时最高 8 次）；
  3. 审批主审 `reviewCompletion` 仅给 `1024` tokens 且遇模型返回非 JSON 格式时未带显式裁判信封重试，导致 `glm-5-turbo` **7 次**报“模型裁决格式无效”（其中 5 次升级 5 分钟审批超时）。

---

## 一、修改内容

| 文件 | 修改说明 |
|---|---|
| `agent/planner.go`、`agent/planner_policy.go`、`agent/planner_policy_test.go` | ① 在 `Planner` 上维护按 `explorationID` 隔离的 `refusedBacklogSig`（带互斥锁），跨心跳轮次记住已拒过的同一 backlog 签名：首次遇新 backlog 仍严格拒绝一次，若下一轮 backlog 未变且 Planner 给出 `>=20` 字具体说明则放行，一旦派发新意图或 backlog 变动即自动清零；② 新增 `Planner.SetRunTimeout` 与 `roundTimeoutBudget()`（默认 `8m`，尊重配置且上限 `20m`，仍受任务 deadline 严格夹紧）；补充单测 `TestPlannerCrossRoundBacklogRefusalAndTimeoutBudget`。 |
| `server/task_llm.go` | 组装 `Planner` 时接入 `pl.SetRunTimeout(time.Duration(s.agentRunSeconds("planner")) * time.Second)`，使其尊重数据库 `agents.planner.run_seconds`。 |
| `server/intercept.go`、`server/intercept_review_test.go` | ① 将 `reviewCompletion` 输出上限从 `1024` 提升至 `2048`（保持原裸 JSON 契约兼容现有单测）；② 主审 `ParseVerdict` 解析失败时自动以 `secondaryReviewCompletion`（`【安全审计裁判任务】` 显式单行 JSON 信封 + `2048` tokens）重试一次再判定格式无效；补充单测 `TestReviewCompletionFallbackEnvelopeRecoversInvalidFormat`。 |

---

## 二、不变量核对与验证结果

- **不变量**：严格满足 `INV-001` ~ `INV-014`（无 Schema 或公开 API 破坏性变更）。
- **验证状态**：`已通过测试`（`go vet ./...`、`GOOS=linux GOARCH=amd64 go vet ./...`、临时 PG `go test -p 1 -race -count=1 ./agent ./server ./intercept`、`-tags embedui` 本地与双机 `jkt-236`/`lanxu-cf` 冒烟验证）。
- **回退方式**：`git revert <commit>` 或双机切回 `artex.bak-pre-v2820`。
