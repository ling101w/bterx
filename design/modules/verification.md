# Verification & Reporting 模块（漏洞优先入库、同源软去重、确定性验真与报告）

## 1. 设计目的

将**一线漏洞挖掘（Worker）**与**流量补绑、确定性复现验真、Markdown 报告成文（下游 Reporter / Retester）**彻底解耦：既保证 Worker 拿到实锤漏洞后第一时间落库不丢成果（同源多别名仅做非阻塞软提醒），又通过纯 Go 确定性验真器排除 SPA 200 壳、占位符密钥、LB 漂移与时间抖动假阳性。

> **关于目标验收权（`v2.2` · [ADR-006](../decisions/ADR-006.md)）**：`v2` 曾实验性引入独立 Reviewer 把关官，但在 15 小时真实长跑中 8 次提审全撞 16 轮预算未裁决、净收益为负，已于 `v2.2` 正式退役；任务目标验收 `prove_goal` 交回 Planner 结合 `list_findings` 直接核对。

## 2. 数据流（`v2.2`）

```mermaid
flowchart LR
    W["Worker<br/>report_finding (优先入库 + 同源软提醒)"] --> FR["findingRecorder<br/>事务写 finding + exploration_node"]
    FR -->|工具触发器| RP["Reporter Agent<br/>读取流量 + verify_poc + 成文"]
    FR -. 人工启动 .-> RT["Retester Agent<br/>独立复测 + verify_poc / diff_identity"]
    MITM["MITM 录包代理<br/>traffic/"] --> FT["finding_traffic 绑定<br/>版本一致性校验"]
    RP --> FT
    RP --> VP["纯 Go 确定性验真器<br/>evidence/verifier.go"]
    RT --> VP
    RP --> MD["update_finding_report<br/>Markdown 报告 + evidence_version"]
```

## 3. 核心能力

1. **优先入库与同源多别名软提醒（Ingest-First · `v2.2`）**：`report_finding` 在 Worker 端不强卡 `traffic_refs` 或 `verify_poc`，避免 Worker 耗尽步数在找流量 ID 上导致丢洞；落库后通过 `detectSameOriginFindingHint`（[agent/finding_dedup_hint.go](../../agent/finding_dedup_hint.go)）检测本任务是否已有同源 IP/端点漏洞，仅返回非阻塞 `possible_same_origin_hint` 提醒 Worker 合并多别名同源洞、绝不误杀真洞。
2. **纯 Go Proof-Carrying 确定性验真器（`verify_poc` · 0 LLM）**：
   - 专属绑定给下游 `reporter` / `retester`（已从一线 `worker` 解绑）；
   - 支持 7 种模式：`idor_triplet`（账号 A 基准 + 越权攻击 + 不存在 ID 负对照，自动拦 SPA 200 壳）、`cors`、`open_redirect`、`secret_leak`（排占位符）、`http_replay`（动态 Canary 正负对照）、`boolean_blind`（交错多轮）、`time_blind`（交错多轮中位数延迟差）；按用户决定**不含 OOB 外带模式**。
3. **跨身份响应差异比对（`diff_identity`）**：纯只读对比不同账号/角色已录流量响应结构与字段差异，辅助越权判定（绑定给 Worker、Reporter、Retester，已从 Planner 解绑）。
4. **全量 MITM 录包可切换**：默认开启全量 MITM 录包，管理员可在设置中通过 `worker_full_mitm_capture` 关闭全量录包、切回按需 `bterx-capture` wrapper。
5. **报告版本防串号**：`update_finding_report` 强制校验 `evidence_version`，防止证据变更后报告静默过期。

## 4. 上下游依赖关系

- **上游**：`agent/tools.go` (`addFinding`)、`agent/finding_dedup_hint.go`、`traffic/`（MITM 录制与存储）、`server/triggers.go`（`report_finding` 触发器）
- **下游**：`db/finding_traffic.go`、`server/finding_report.go`、`server/finding_retests.go`、`server/finding_cases.go`、经验整理 Agent（`experience_curator`）

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 纯 Go 确定性验真器 | `evidence/verifier.go`, `agent/tools.go` | `Verifier.Verify`, `verifyPoCTool` |
| 同源多别名非阻塞软提醒（`v2.2`） | `agent/finding_dedup_hint.go`, `agent/tools.go` | `detectSameOriginFindingHint`, `extractFindingOriginSignals` |
| 身份响应差异比对 | `traffic/identity_diff.go` | `IdentityDiff` |
| 漏洞事务写入与工作流 | `agent/finding_recorder.go`, `agent/finding_workflow.go` | `FindingRecorder`, `findingRefsFromHint` |
| 下游报告、复测与触发器 | `server/finding_report.go`, `server/finding_retests.go`, `server/orchestration.go` | `reporterToolCallMessage`, `migrateReporterWorkflow` |
| 流量录制与归档 | `traffic/traffic.go`, `traffic/evidence.go` | MITM Proxy / Blob 存储 |

## 6. 关联约束与决策

- **关联不变量**：`INV-006`、`INV-008`、`INV-009`
- **关联决策**：[ADR-003](../decisions/ADR-003.md)、[ADR-006](../decisions/ADR-006.md)

## 7. 已知问题

- `verify_poc` 依赖明确构造的验证规约，尚未覆盖全部复杂多步状态机业务逻辑漏洞，复杂漏洞仍需下游 Retester 或人工结合完整复现包核验。
- Reporter / Retester 与主循环共享数据库与上游模型配额，高并发任务下存在争用。
