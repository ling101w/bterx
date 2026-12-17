# Verification & Reporting 模块（独立 Reviewer 目标验收、漏洞优先入库、确定性验真与报告）

## 1. 设计目的

在两个层次上严格落实**执行与验收分离**：
1. **目标级独立验收（`v2` 新增 · Reviewer 验收官）**：Planner 认为任务目标达成时不得自批 `prove_goal`，必须提交给**复用 Worker 运行时、全新隔离上下文、持批判性提示词**的独立 Reviewer，亲自核对黑板/流量并按需用 `verify_poc` 或只读命令复现后再排他裁决通过或驳回；
2. **漏洞级优先入库与下游成文（Reporter / Retester）**：一线 Worker 拿到实锤漏洞后第一时间 `report_finding` 落库不丢成果，下游 Reporter / Retester 结合纯 Go 确定性验真器完成流量补绑、排假与高质量 Markdown 报告。

## 2. 双闭环数据流（`v2`）

```mermaid
flowchart LR
    subgraph GoalGate["目标级独立验收闭环（v2 新增）"]
        PL["Planner<br/>request_goal_review"] --> RC["Engine.RequestGoalReview<br/>单飞去重 server/reviewer.go"]
        RC --> RV["独立 Reviewer 验收官<br/>agent/reviewer.go<br/>全新隔离会话 + 批判性提示词"]
        RV -->|通过| PG["prove_goal -> met<br/>全 met 则结案"]
        RV -->|驳回含缺失证据| RJ["reject_goal_review<br/>唤醒 Planner 补证"]
    end

    subgraph FindingPipe["漏洞级优先入库与成文流水线"]
        W["Worker<br/>report_finding (优先入库)"] --> FR["findingRecorder<br/>事务写 finding + exploration_node"]
        FR -->|工具触发器| RP["Reporter Agent<br/>读取流量 + verify_poc + 成文"]
        FR -. 人工启动 .-> RT["Retester Agent<br/>独立复测 + verify_poc / diff_identity"]
        MITM["MITM 录包代理<br/>traffic/"] --> FT["finding_traffic 绑定<br/>版本一致性校验"]
        RP --> FT
        RP --> MD["update_finding_report<br/>Markdown 报告 + evidence_version"]
    end

    VP["纯 Go 确定性验真器<br/>evidence/verifier.go"]
    RV --> VP
    RP --> VP
    RT --> VP
```

## 3. 核心能力

1. **独立 Reviewer 验收官（`v2` 新增 · `agent/reviewer.go` + `server/reviewer.go`）**：
   - **架构复用、上下文隔离**：直接复用 Worker 的 Pi RPC / Norma 双运行时，在全新隔离目录 `<taskDir>/review-g<goalID>-<ts>/` 启动（默认 40 次工具预算、8 分钟墙钟上限），完全不继承 Planner 或原 Worker 对话历史；
   - **批判性审查提示词（`reviewerDefaultTmpl`）**：默认质疑“是否真达目标、证据是否自洽、是否 SPA 假 200 / 无危害自曝 / 级别未达标”；
   - **受控只读/验真工具集（`ReviewerTools()`）**：`graph_overview`、`list_findings`、`get_finding`、`get_worker_trace`、`list_traffic`、`get_traffic`、`diff_identity`、`verify_poc`、只读 Bash 复现（受 Guard 约束），以及**排他裁决工具 `prove_goal` / `reject_goal_review`**；
   - **回退开关**：默认启用（`IndependentReviewerEnabled() == true`），设置 `ARTEX_INDEPENDENT_REVIEWER=0` 可紧急退回 Planner 直批模式。
2. **优先入库（Ingest-First）**：`report_finding` 在 Worker 端不强卡 `traffic_refs` 或 `verify_poc`，避免 Worker 耗尽步数在找流量 ID 上导致丢洞；返回独立 `finding_id` 与探索节点 `finding_node_id`。
3. **纯 Go Proof-Carrying 确定性验真器（`verify_poc` · 0 LLM）**：
   - 绑定给 `reviewer`、`reporter`、`retester`（已从一线 `worker` 解绑，并在 `server/task_llm.go` 为 Worker 实例注入 `evidence.NewVerifier(s.m.Traffic(), nil)` 供 Reviewer 运行时复用）；
   - 支持 7 种模式：`idor_triplet`（账号 A 基准 + 越权攻击 + 不存在 ID 负对照，自动拦 SPA 200 壳）、`cors`、`open_redirect`、`secret_leak`（排占位符）、`http_replay`（动态 Canary 正负对照）、`boolean_blind`（交错多轮）、`time_blind`（交错多轮中位数延迟差）；按用户决定**不含 OOB 外带模式**。
4. **跨身份响应差异比对（`diff_identity`）**：对比不同账号/角色流量响应结构与字段差异，辅助越权判定（绑定给 Worker、Reviewer、Reporter、Retester，已从 Planner 解绑）。
5. **全量 MITM 录包可切换**：默认开启全量 MITM 录包，管理员可在设置中通过 `worker_full_mitm_capture` 关闭全量录包、切回按需 `bterx-capture` wrapper。
6. **报告版本防串号**：`update_finding_report` 强制校验 `evidence_version`，防止证据变更后报告静默过期。

## 4. 上下游依赖关系

- **上游**：`agent/planner.go` (`request_goal_review`)、`agent/tools.go` (`addFinding`)、`traffic/`（MITM 录制与存储）、`server/triggers.go`（`report_finding` 触发器）
- **下游**：`server/engine.go`（`completePlannerTask` / `NotifyGoalReviewResult`）、`db/finding_traffic.go`、`server/finding_report.go`、`server/finding_cases.go`、经验整理 Agent（`experience_curator`）

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 独立 Reviewer 验收官与工具集（`v2`） | `agent/reviewer.go`, `server/reviewer.go` | `Worker.ReviewGoal`, `ReviewerTools`, `reviewerDefaultTmpl`, `Engine.RequestGoalReview`, `requestGoalReviewTool`, `rejectGoalReviewTool`, `IndependentReviewerEnabled` |
| 纯 Go 确定性验真器 | `evidence/verifier.go`, `agent/tools.go` | `Verifier.Verify`, `verifyPoCTool` |
| 身份响应差异比对 | `traffic/identity_diff.go` | `IdentityDiff` |
| 漏洞事务写入与工作流 | `agent/finding_recorder.go`, `agent/finding_workflow.go` | `FindingRecorder`, `findingRefsFromHint` |
| 下游报告、复测与触发器 | `server/finding_report.go`, `server/finding_retests.go`, `server/orchestration.go` | `reporterToolCallMessage`, `migrateReporterWorkflow` |
| 流量录制与归档 | `traffic/traffic.go`, `traffic/evidence.go` | MITM Proxy / Blob 存储 |

## 6. 关联约束与决策

- **关联不变量**：`INV-003`、`INV-006`、`INV-008`、`INV-009`
- **关联决策**：[ADR-003](../decisions/ADR-003.md)、[ADR-005](../decisions/ADR-005.md)

## 7. 已知问题与待观测点（`v2`）

- 独立 Reviewer 拦截误报的准确率与是否存在对同一目标反复驳回拉锯的情况，待 [EXP-002](../experiments/EXP-002-v1-vs-v2.md) 在真实 SRC 任务中检验。
- `verify_poc` 依赖明确构造的验证规约，尚未覆盖全部复杂多步状态机业务逻辑漏洞，复杂漏洞仍需 Reviewer / Retester 或人工结合完整复现包核验。
- Reviewer / Reporter / Retester 与主循环共享数据库与上游模型配额，高并发任务下存在争用。
