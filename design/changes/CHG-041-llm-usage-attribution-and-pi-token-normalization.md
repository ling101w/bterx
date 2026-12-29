# CHG-041：全链路 LLM 用量角色/任务归因修复与 Pi Worker `InputTokens` 全量口径归一化（M6）

- **日期**：2026-12-29
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「你先做 1 吧」（针对离线演化评审 M6：深挖并修复 `llm_usage` 中 14.4 亿未归因 `worker=''` Token 暗漏与账本口径失真）

---

## 一、根因诊断（双机 PG 黑板 + 源码实证）

在蓝旭 `bterx_tsecbench_bctf_r2`（12-20 起 17,471 次 `worker=''` 调用、1,154.6M 输入）与 `jkt-236` `artex`（4,968 次、286.3M 输入）上联合源码溯源，定位出**两类叠加缺陷**及**一类高耗观测发现**：

1. **5 处后台与触发器调用路径缺失 `worker` / `task_id` / `exploration_id` 归因**：
   - `llmrec/llmrec.go` `parseSession` 仅识别 `exp<N>-<role>`；
   - `ChatAgent.Chat`（`sessionID="conv-<id>"`，覆盖 `reporter` 564 会话 / `auto` 48 会话 / `pentest` / 自定义对话）未调用 `llmrec.WithWorker`，且 `runTriggeredRun` 未把 `item.taskID` 与对应 `exploration_id` 挂到 `ctx`；
   - `Dreamer`（`server/dreamer.go`）、`Challenger`（`server/challenger.go`）、`FindingVerifier`（`server/finding_verifier.go`）直接走 `fastModelProvider()`，均未挂 `llmrec.WithWorker`/`WithTaskID`/`WithExplorationID`/`transcript.WithSessionID`；
   - `Planner.Plan` 未在调用 `Compactor.OnPlannerRound` 前把注册表 `taskID` 写入 `ctx`；`agent/goals.go` 未显式传 `llmrec.WithTaskID`。
2. **Pi Worker `InputTokens` 违背全仓全量输入契约（口径混用导致 20× 偏差与缓存率爆表）**：
   - 全仓 `norma/llm`（Anthropic + OpenAI）与 WebUI `overview-tab.tsx:cacheHitRate(cache_read, input_tokens)` 统一定义 **`InputTokens` = 全量输入（含 `CacheRead` + `CacheWrite` 子集）**；
   - `pi-ai`（`@mariozechner/pi-ai` `openai-completions.js:805`）将 `usage.input` 归一化为 **不含缓存的净新输入**（`promptTokens - cacheRead - cacheWrite`），而 `agent/worker_pi.go` 直接透传了 `ev.Message.Usage.Input`，导致 Pi Worker 在 `llm_usage` 中 `input_tokens` 远小于 `cache_read`（例如蓝旭 `worker`: `291.8M` vs `6,551M` 缓存读），而 `norma` 路径的 `reporter`/`auto`/`planner` 记录的是含缓存全量输入，造成跨角色直接比对与全局聚合严重失真。
3. **顺带定位的真实成本大户（待后续策略决策）**：
   - 蓝旭历史 `worker=''` 实际主要由 **`auto`（48 会话，净未缓存 ~3.76B，缓存率 91.9%）** 与 **`reporter`（564 会话，净未缓存 ~436M，缓存率 90.4%，已超全部 76K 轮 Worker 净未缓存 291.8M 的 1.5 倍）** 构成；单次 `reporter` 写报告最高跑 44 轮 LLM、24–34 次 `Bash`（且 `max_turns=0` 无上限），值得作为下一轮专项降本目标。

---

## 二、修改内容

- `llmrec/llmrec.go`：新增 `WithExplorationID` / `ExplorationIDFrom`（在 `Stream` 与 `Complete` 中优先读取）；`parseSession` 为 `"conv-*"` / `"conntest-*"` 提供 `"chat"` / `"conntest"` 兜底角色，杜绝空 `worker`。
- `agent/chat.go`：`ChatAgent.Chat` 自动附加 `llmrec.WithWorker(ctx, agentKey)`。
- `server/conversations.go`：新增 `runConversationSyncWithTask`，`runTriggeredRun` 在 `item.taskID > 0` 时把 `task_id` 与对应 `exploration_id` 注入 `ctx`。
- `server/dreamer.go`、`server/challenger.go`、`server/finding_verifier.go`：分别为 `dreamer`、`challenger`、`verifier` 补齐 `llmrec.WithWorker`、`llmrec.WithTaskID`、`llmrec.WithExplorationID` 与稳定 `transcript.WithSessionID`。
- `agent/planner.go`、`agent/goals.go`：显式透传注册表 `taskID`（确保 `Compactor` 与 `Goals` 在 `task_id != exploration_id` 时归因仍精确）。
- `agent/worker_pi.go`：将 Pi Worker 单轮与汇总 `inT` 归一化为 `ev.Message.Usage.Input + crT + cwT`，全面对齐 `norma/llm` 与前端 `cacheHitRate` 全量输入契约。
- 测试：`llmrec/llmrec_test.go`、`agent/worker_pi_test.go`、新增 `server/chg041_usage_attribution_test.go`。

---

## 三、验证命令与状态

- `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：**`已通过测试`**（双平台 0 警告）
- 临时 PG `go test -p 1 -race -count=1 ./llmrec ./agent ./server`：**`已通过测试`**（`llmrec` 2.1s / `agent` 18.9s / `TestCHG041LLMUsageAttributionForDreamerChallengerVerifierAndReporter` 0.25s / 全量 `server` 104.4s，0 failures，0 data races）
- `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.28-chg041' ./cmd/artex` + 临时 PG 启动冒烟（`INV-012`）：**`已通过测试`**（`/`=200、`/api/health`=200）
- 远端实例热更（蓝旭 `18919` / `jkt-236` `18787`）：**`尚未验证`**（待确认后热更观察 24h `worker=''` 归零效果）

- **回退方式**：`git revert <commit>`（无任何数据库表结构变更）。
