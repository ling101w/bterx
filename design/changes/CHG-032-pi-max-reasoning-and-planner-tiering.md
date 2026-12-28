# CHG-032：打通 Pi Worker `reasoning_effort=max` 透传与 Planner `high`/`max` 思考档位调度

- **日期**：2026-12-28
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「我想让他吃到（`deepseek-v4.1-flash` 的 `max` 思考） 你看看吧 能不能让 planner 意识到可以用 `max` 和 `high` 来个方案」→ 负责人拍板采用方案 A（双 Profile 档位 + Pi `thinkingLevelMap` 透传 + Planner 透出 `reasoning_effort`）并合入主线。

---

## 一、问题根因

1. `agent/worker_pi.go` `buildPiModelsJSON()` 对 `case "max":` 硬降级为 `thinkingLevel = "high"`（因 Pi CLI `--thinking` 仅接受 `minimal/low/medium/high/xhigh`），导致配置为 `reasoning_effort="max"` 的模型在 Pi Worker 实际仍发送 `high`。
2. `agent/commander.go` `PlannerLLMProfile` 与 `server/task_llm.go` `plannerLLMProfiles()` 仅暴露 `id/name/model/format/is_default`，未暴露 `reasoning_effort`，Planner 无法感知同一模型存在 `high` 与 `max` 两个思考档位，也缺乏按复杂度/卡壳原地升档到 `max` 的提示词引导。
3. `server/pi_llm_proxy.go` 在主 Profile 故障转移到备用 Profile 时仅改写顶层 `model`，若主 Profile 发出了 `reasoning_effort: "max"` 而备用模型不支持 `max`，存在 400 风险。

---

## 二、修改内容

| 文件 | 修改说明 |
|---|---|
| `agent/worker_pi.go`、`agent/worker_pi_test.go` | `buildPiModelsJSON` 对 `case "max":` 改为输出 `thinkingLevel = "xhigh"` 并在 `modelEntry` 写入 `thinkingLevelMap: {"xhigh": "max"}`（利用 `pi-ai@0.73.1` 原生 `ModelDefinitionSchema.thinkingLevelMap` 映射，发出精确 `reasoning_effort: "max"`）；补充单测验证 `lvl=="xhigh"` 及 JSON `thinkingLevelMap.xhigh=="max"`。 |
| `agent/commander.go`、`server/task_llm.go` | `PlannerLLMProfile` 新增 `ReasoningEffort` 与 `ThinkingType` 字段（不含任何密钥，满足 `INV-007`），`plannerLLMProfiles()` 从 `db.LLMProfile` 填入，供 `graph_overview.llm_profiles` 透出。 |
| `agent/planner.go`、`agent/src_planner_funnel_test.go` | 精炼更新 `plannerDefaultTmpl` 派单与 `escalate_work` 段落（保持在 2,200 rune 紧凑预算内），引导 Planner 默认用快模型/`high` 档铺面，遇复杂链或正向原语卡壳时按 `llm_profiles.reasoning_effort` 预锁或原地 `escalate_work` 切 `max` 档 / 强模型；补充契约与序列化单测。 |
| `server/pi_llm_proxy.go`、`server/pi_llm_proxy_test.go` | 新增 `rewriteRequestForCandidate(body, target, failover)`：主请求（`failover=false`）仅对齐 `model`、100% 原样透传 `reasoning_effort`；仅故障转移至备用 Profile（`failover=true`）时将 OpenAI `reasoning_effort`（或 Anthropic `output_config.effort`）对齐到备用 Profile 配置（空则剔除），并补充 `TestPiLLMProxyFailoverAlignsReasoningEffort` 单测。 |

---

## 三、不变量核对与验证结果

- **不变量**：严格满足 `INV-001` ~ `INV-014`（0 DB Schema 迁移、0 新增工具、Worker 提示词 0 改动；Planner 默认提示词经 `INV-012` Code as Source of Truth 开机自动同步未定制实例）。
- **验证命令与真实结果**：
  1. `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：`已通过测试`（0 警告）
  2. `go test -race -count=1 ./agent`：`已通过测试`（`ok zhixu/agent 14.000s`，含 `TestBuildPiModelsJSONAndEnv` 与 `TestSRCPlannerUnifiedContractAndNoTodoWrite`）
  3. 临时 PG 库 `ARTEX_PG_DSN=... go test -race -count=1 -run "TestJoinUpstreamLLMURLAndModelRewrite|TestLLMConcurrencyGate|TestPiLLMProxy|TestEscalateWork|TestPinnedProfile|TestSupervisor" ./server`：`已通过测试`（`ok zhixu/server 10.670s`）
  4. `go build -trimpath -tags embedui` + 临时 PG 启动冒烟 & `GOOS=linux GOARCH=amd64 go build -trimpath -tags embedui`：`已通过测试`（`/` HTTP `200`、`/api/health` HTTP `200`，Linux 二进制 `81M`）
  5. 蓝旭实机 `pi@0.73.1`（`--thinking xhigh` + `thinkingLevelMap:{"xhigh":"max"}`）直连 `workbuddy2api-hub (:8789)` 冒烟：`已通过测试`（回复 `PONG`，`journalctl` 实录 `model=deepseek-v4.1-flash client_effort='max' -> upstream_effort='max'`）
  6. 线上完整 SRC / Benchmark 长期实跑由 Planner 自主从 `high` 升档 `max` 效果：`尚未验证`（待热更并配好 `DeepSeek-V4.1-Flash MAX` Profile 后观察）。
- **回退方式**：`git revert <commit>` 或在模型管理中删除/停用 `MAX` Profile。
