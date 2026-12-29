# CHG-036：智谱 1310 周期限额 5 层熔断闭环、Dreamer/Compaction 加固与工具/锚点摩擦修复

- **日期**：2026-12-29
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「看看 jkt 服务器 昨天运行有啥 bug 没」「1+2」「直接报 blocked 交还 Planner 决策 别的都改吧 改了几个推送代码」

---

## 一、故障复盘（`jkt-236` 12-28～12-29 实跑遥测）

1. **智谱 `code:"1310"` 周/月额度耗尽引发 1,357 次无效重试 + 70 次熔断循环**：
   - `glm`（`profile #1`，`glm-5.4`）自 `12-28 03:50` 起返回 `429 {"error":{"code":"1310","message":"您已达到每周/每月使用上限，您的限额将在 2026-12-30 11:01:23 重置。"}}`。
   - 5 个环节叠加放大：① `IsQuotaExhaustedMessage` 未匹配 `1310` / `使用上限` / `限额将在`，将其误判为瞬时限流；② `llmpool.Registry.Trip` 最长仅冷却 30 分钟且不解析重置时间，每 30 分钟重醒撞墙刷出 `trips=70`；③ `pi_llm_proxy` 透传原 429 给 Pi CLI 触发其内层 3 次重试，`engine.go` `retryableWorkerModelError` 未排除 Pi 的额度错误再外层重跑 2 次；④ `graph_overview.llm_profiles` 未暴露熔断态、`SetProfileValidator`/`EscalateWork` 不拦截已熔断配置，导致意图 `#4364` 被反复 pin 回死模型 `glm`；⑤ 存量已 pin 意图领取时无同家族替代仍硬派给死模型。
2. **Dreamer 反思 23 次失败**：`4096` 与 `8192` 两次尝试共用同一 90s 超时上下文致 10 次超时；模型将 `evidence[].id` / `from_fact_id` 输出为字符串时触发强类型 `int64` 反序列化失败。
3. **Compaction 上游 400 毒块重复重放**：`exp=4` 同一批块在 4 分钟内因 `status 400 invalid_request_error` 反复重试 4 次，无坏块冷却跳过（`STATE.md` 既有待办项）。
4. **工具与落库小摩擦**：`record_fact` 传入不存在的 `asset_id` 触发原始 PG 外键错误 `SQLSTATE 23503`；`get_task_worker_trace` / `search_task_worker_traces` 等跨任务工具拒绝整型 `task_id` 报错 15 次；`piBridgeServer.Close()` 优雅关停超时 2s 后未强制 `Close()` 残留连接（11 次超时日志）。

---

## 二、修改内容

| 文件 | 修改说明 |
|---|---|
| `agent/provider.go`、`agent/provider_quota_test.go` | `IsQuotaExhaustedMessage` 拆分无歧义硬限额/欠费标记（智谱 `code:"1310"`、`使用上限`、`每周/每月`、`限额将在`、`weekly/monthly limit` 等）并置于 `transientQuotaLimit` 之前，避免网关/Pi 拼接 `Too Many Requests` 或 `rate_limit_error` 前缀导致漏判，同时严格排除智谱 `code:"1302"` 瞬时速率限制；补齐正负单测。 |
| `llmpool/health.go`、`llmpool/health_policy_test.go` | 新增 `ParseResetTime(errMsg, now)`（`FindAllStringSubmatch` 遍历全部时间候选取首个未来时间并夹紧 `<= 7d`，统一 `time.ParseInLocation` 兼容 RFC3339 与分/秒格式，防止日志前缀时间遮蔽重置时间）与 `Registry.TripUntil`；`Trip(..., hard=true)` 自动将 `OpenUntil` 延长至 `max(阶梯冷却, resetTime)`，保留 UI `Reset` 手动恢复能力；补齐单测。 |
| `server/pi_llm_proxy.go`、`server/pi_llm_proxy_test.go` | 命中 `isQuotaExhaustedError` 时 0 重试硬熔断切备；无备用候选需返回给 Pi CLI 时将 `429` 改写为 `402 Payment Required`（保留原 JSON body），阻断 Pi 内置 429 重试；补齐智谱 `1310` 回归单测。 |
| `agent/commander.go`、`server/task_llm.go` | `PlannerLLMProfile` 新增零密钥字段 `CircuitOpen` / `CooldownUntil` 供 `graph_overview.llm_profiles` 透出；`SetProfileValidator` 与 `SetEscalateWork` 拦截已熔断目标配置，`escalateWorkTool` 校验失败时查 `listProfiles()` 直接回显精确恢复时间。 |
| `server/engine.go`、`server/supervisor_probe.go`、`server/server.go`、`server/supervisor_test.go` | ① `retryableWorkerModelError` 排除 `isQuotaExhaustedError` 与 `isUpstreamAuthOrRestrictedError`；② 新增 `Engine.SetProfileHealthChecker` 接线 `s.llmHealth`；③ `resolveWorkerForIntent` 在 `pinned_profile_id` 熔断且无同家族健康替代时，**不降级不空跑，直接返回阻断原因由 `runWorkerStep` 标记 `blocked` 并唤醒 Planner 决策**；补齐单测。 |
| `agent/dreamer.go`、`agent/dreamer_test.go` | 每次 `maxTok` 尝试独立分配 90s 超时上下文；为 `DreamerCitation` 与 `DreamerProposal` 增加弹性 JSON 反序列化，兼容 `"101"` / `"#102"` / `"fact#102"` 等字符串 ID，保持严格原文引用校验不变；补齐单测。 |
| `agent/compaction.go`、`agent/compaction_test.go` | 新增确定性 4xx（`400`/`403`/`422`/`invalid_request_error`/`content_filter`）毒块 30 分钟冷却表（按 `expID:blockSignature` 键控，节点变化自动重试），并在 `minor()` 截取 `maxBlocksPerRun` 之前及 `major()` 计算 `toCreate`/`stale` 之前前置跳过冷却中坏块，防止饿死后续健康块或误删既有旧摘要；补齐单测。 |
| `db/exploration.go`、`db/finding_traffic.go` | `addNodeContext`、`Anchor` 与 `RecordFindingTx` 写入 `exploration_anchors` 统一改为 `INSERT ... SELECT $1, id FROM assets WHERE id=$2 ON CONFLICT DO NOTHING`（并跳过 `<=0`），消除 `record_fact`/`report_finding` 的 `SQLSTATE 23503` 外键报错（守 `INV-009`）。 |
| `server/orchestration.go`、`server/orchestration_migration_test.go` | 新增 `taskIDParam`（JSON Schema `anyOf: [string, integer]`，兼容 OpenAI/Anthropic/DeepSeek/GLM/Gemini 网关）与 `parseTaskIDParam`，使 8 个跨任务工具兼容字符串与整型 `task_id`；补齐单测。 |
| `agent/worker_pi.go` | `piBridgeServer.Close()` 在 2s `Shutdown` 超时后自动调用 `b.srv.Close()` 强制断开悬挂连接并降噪超时日志。 |

---

## 三、不变量核对与验证结果

- **不变量**：严格遵守 `INV-003`（终态保护）、`INV-007`（`PlannerLLMProfile` 仅暴露熔断状态与恢复时间，零密钥）、`INV-010`（协调者连续失败仍显式暂停）、`INV-012`（`-tags embedui` 编译与 `/` HTTP `200` 冒烟）。
- **验证状态**：
  - `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：`已通过测试`（0 警告）
  - 临时 PG `go test -p 1 -race -count=1 ./llmpool/... ./db/... ./agent/...`：`已通过测试`（`llmpool` 1.5s、`db` 21.5s、`agent` 18.4s，0 failures / 0 races）
  - 临时 PG `go test -race -count=1 ./server/...` 针对性回归与隔离复测：`已通过测试`
  - `-tags embedui` 双平台编译（macOS + Linux amd64 `design-v2.8.25-chg036`）及本地 `/`、`/api/health` HTTP `200` 冒烟：`已通过测试`
- **回退方式**：`git revert <commit>`；`jkt-236` 回切 `/data/bterx/artex.bak-pre-chg036`。
