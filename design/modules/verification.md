# Verification & Reporting 模块（纯只读结案把关、漏洞优先入库、确定性验真与报告）

## 1. 设计目的

在两个完全独立的层次上落实**执行与把关/成文分离**：
1. **关任务/达标级纯只读把关（`v2` 新增 · Reviewer 结案把关官）**：**只在 Planner 准备宣布目标达成并关闭任务时触发**（绝不拦一线 `report_finding` 挖洞）。Planner 不得自批 `prove_goal`，必须提交给全新隔离的**纯只读 Reviewer**，仅看黑板、资产覆盖（含 `list_untested_assets`）、已录流量与 Worker 轨迹审查“目标真达标了吗、有没有偷懒早停、证据和流量自洽吗”，排他裁决通过关任务或驳回继续推进；
2. **漏洞级优先入库与下游成文（Reporter / Retester）**：一线 Worker 拿到实锤漏洞后第一时间 `report_finding` 落库不丢成果，下游 Reporter / Retester 负责流量补绑、纯 Go 确定性验真（`verify_poc` / `diff_identity`）与高质量 Markdown 报告。

## 2. 双闭环数据流（`v2`）

```mermaid
flowchart LR
    subgraph GoalGate["关任务 / 目标达成纯只读把关闭环（v2 新增）"]
        PL["Planner 准备关任务<br/>request_goal_review"] --> RC["Engine.RequestGoalReview<br/>单飞 + 证据水位防拉锯<br/>server/reviewer.go"]
        RC --> RV["纯只读 Reviewer 结案把关官<br/>agent/reviewer.go<br/>严禁 Bash/联网/verify_poc<br/>只查黑板/未测资产/已录流量/轨迹"]
        RV -->|达标可关任务| PG["prove_goal -> met<br/>全 met 则关闭任务"]
        RV -->|未达标或过早关任务| RJ["reject_goal_review<br/>记证据水位并唤醒 Planner"]
    end

    subgraph FindingPipe["漏洞级优先入库与下游成文流水线（不经过 Reviewer）"]
        W["Worker<br/>report_finding (优先入库)"] --> FR["findingRecorder<br/>事务写 finding + exploration_node"]
        FR -->|工具触发器| RP["Reporter Agent<br/>读取流量 + verify_poc + 成文"]
        FR -. 人工启动 .-> RT["Retester Agent<br/>独立复测 + verify_poc / diff_identity"]
        MITM["MITM 录包代理<br/>traffic/"] --> FT["finding_traffic 绑定<br/>版本一致性校验"]
        RP --> FT
        RP --> MD["update_finding_report<br/>Markdown 报告 + evidence_version"]
        VP["纯 Go 确定性验真器<br/>evidence/verifier.go"]
        RP --> VP
        RT --> VP
    end
```

## 3. 核心能力

1. **纯只读独立结案把关官（`v2` 新增 · `agent/reviewer.go` + `server/reviewer.go`）**：
   - **介入时机精准**：仅当 Planner 决定宣布目标达成、关闭任务时由 `request_goal_review` 触发，**绝不介入单个漏洞的 `report_finding` 流程**；
   - **纯只读硬隔离**：在进程内以全新 `agentcore.NewSession` 运行（默认最多 16 步、4 分钟超时，不启 Pi 子进程，关闭 `WebFetch`/`WebSearch`，无 Bash/文件写/MITM 代理，且用 `reviewerReadOnlyHooks` 在 `PreToolUse` 层硬拦一切非白名单工具）；
   - **纯只读 + 排他裁决工具集（`ReviewerTools()`）**：`graph_overview`、`list_goals`、`list_findings`、`list_facts`、`node_detail`、`expand_digest`、`list_assets`、`list_untested_assets`、`get_worker_trace`、`search_all_worker_traces`，叠加只读录包工具 `traffic_search`、`traffic_get`、`traffic_blob`、`diff_identity`，以及**排他裁决 `prove_goal` / `reject_goal_review`**；不含 `verify_poc`、不含明文凭据 `get_material`、不含任何执行或派单工具；
   - **防拉锯证据水位**：驳回后若黑板未新增任何 `confirmed` 事实或漏洞，引擎在 Go 层直接拒绝立刻重复提审（0 Token）；复审 ≥2 次时提示聚焦硬性未达标项；
   - **回退开关**：默认启用（`IndependentReviewerEnabled() == true`），设置 `ARTEX_INDEPENDENT_REVIEWER=0` 可紧急退回 Planner 直批模式。
2. **优先入库（Ingest-First）**：`report_finding` 在 Worker 端不强卡 `traffic_refs` 或 `verify_poc`，也不走 Reviewer，避免 Worker 耗尽步数在找流量 ID 上导致丢洞；返回独立 `finding_id` 与探索节点 `finding_node_id`。
3. **纯 Go Proof-Carrying 确定性验真器（`verify_poc` · 0 LLM）**：
   - 专属绑定给下游 `reporter` / `retester`（不给一线 `worker` 也不给纯只读 `reviewer`）；
   - 支持 7 种模式：`idor_triplet`（账号 A 基准 + 越权攻击 + 不存在 ID 负对照，自动拦 SPA 200 壳）、`cors`、`open_redirect`、`secret_leak`（排占位符）、`http_replay`（动态 Canary 正负对照）、`boolean_blind`（交错多轮）、`time_blind`（交错多轮中位数延迟差）；按用户决定**不含 OOB 外带模式**。
4. **跨身份响应差异比对（`diff_identity`）**：纯只读对比不同账号/角色已录流量响应结构与字段差异，辅助越权判定（绑定给 Worker、Reviewer、Reporter、Retester，已从 Planner 解绑）。
5. **全量 MITM 录包可切换**：默认开启全量 MITM 录包，管理员可在设置中通过 `worker_full_mitm_capture` 关闭全量录包、切回按需 `bterx-capture` wrapper。
6. **报告版本防串号**：`update_finding_report` 强制校验 `evidence_version`，防止证据变更后报告静默过期。

## 4. 上下游依赖关系

- **上游**：`agent/planner.go` (`request_goal_review`)、`agent/tools.go` (`addFinding`)、`traffic/`（MITM 录制与存储）、`server/triggers.go`（`report_finding` 触发器）
- **下游**：`server/engine.go`（`completePlannerTask` / `NotifyGoalReviewResult`）、`db/finding_traffic.go`、`server/finding_report.go`、`server/finding_retests.go`、经验整理 Agent（`experience_curator`）

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 纯只读结案把关官与硬白名单（`v2`） | `agent/reviewer.go`, `server/reviewer.go` | `Worker.ReviewGoal`, `ReviewerTools`, `reviewerReadOnlyHooks`, `reviewerDefaultTmpl`, `Engine.RequestGoalReview`, `confirmedEvidenceCount`, `requestGoalReviewTool`, `rejectGoalReviewTool` |
| 纯 Go 确定性验真器 | `evidence/verifier.go`, `agent/tools.go` | `Verifier.Verify`, `verifyPoCTool` |
| 身份响应差异比对 | `traffic/identity_diff.go` | `IdentityDiff` |
| 漏洞事务写入与工作流 | `agent/finding_recorder.go`, `agent/finding_workflow.go` | `FindingRecorder`, `findingRefsFromHint` |
| 下游报告、复测与触发器 | `server/finding_report.go`, `server/finding_retests.go`, `server/orchestration.go` | `reporterToolCallMessage`, `migrateReporterWorkflow` |
| 流量录制与归档 | `traffic/traffic.go`, `traffic/evidence.go` | MITM Proxy / Blob 存储 |

## 6. 关联约束与决策

- **关联不变量**：`INV-002`、`INV-003`、`INV-005`、`INV-006`、`INV-008`、`INV-009`
- **关联决策**：[ADR-003](../decisions/ADR-003.md)、[ADR-005](../decisions/ADR-005.md)

## 7. 已知问题与待观测点（`v2`）

- 纯只读结案把关官在实战中拦截“偷懒早停”与“凑数关任务”的准确率及耗时开销，待 [EXP-002](../experiments/EXP-002-v1-vs-v2.md) 在真实 SRC 任务中检验。
- `verify_poc` 依赖明确构造的验证规约，尚未覆盖全部复杂多步状态机业务逻辑漏洞，复杂漏洞仍需下游 Retester 或人工结合完整复现包核验。
- Reporter / Retester 与主循环共享数据库与上游模型配额，高并发任务下存在争用。
