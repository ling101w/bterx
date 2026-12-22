# Verification & Reporting 模块（漏洞优先入库、同源软去重、确定性验真与报告）

## 1. 设计目的

将**一线漏洞挖掘（Worker）**与**流量关联补绑、纯 Go 确定性复现验真、Markdown 报告成文（下游 Reporter / Retester）**解耦：既保证 Worker 拿到实锤漏洞后第一时间落库不丢成果（同源多别名仅做非阻塞软提醒），又通过纯 Go 确定性验真器排除 SPA 200 壳、占位符密钥、LB 漂移与时间抖动假阳性。任务级目标验收由 Planner 核对本任务 `confirmed` 证据后直接通过 `prove_goal` 完成。

## 2. 数据流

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

1. **优先入库与同源软提醒（Ingest-First）**：`report_finding` 在 Worker 端不以流量绑定完整度或 `verify_poc` 作为阻塞门禁，避免 Worker 耗尽步数丢洞；落库后通过 `detectSameOriginFindingHint`（[agent/finding_dedup_hint.go](../../agent/finding_dedup_hint.go)）检测本任务是否存在同源 IP/端点同类漏洞，返回非阻塞 `possible_same_origin_hint` 软提醒。
2. **纯 Go Proof-Carrying 确定性验真器（`verify_poc` · 0 LLM）**：
   - 专属绑定给下游 `reporter` / `retester`；
   - 支持 7 种确定性验证模式：`idor_triplet`（账号 A 基准 + 越权攻击 + 不存在 ID 负对照，自动拦 SPA 200 壳）、`cors`、`open_redirect`、`secret_leak`（排除占位符）、`http_replay`（动态 Canary 正负对照）、`boolean_blind`（交错多轮）、`time_blind`（交错多轮中位数延迟差）；不含 OOB 外带模式。
3. **跨身份响应差异比对（`diff_identity`）**：纯只读对比不同账号/角色已录流量的响应结构与字段差异，辅助越权判定（绑定给 Worker、Reporter、Retester）。
4. **可切换 MITM 全量录包**：默认开启全量 MITM 录包，管理员可在设置中通过 `worker_full_mitm_capture` 切换为按需 `bterx-capture` wrapper 录制。
5. **报告版本一致性校验**：`update_finding_report` 强制校验 `evidence_version`，防止证据更新后报告内容静默过期。

## 4. 上下游依赖关系

- **上游**：`agent/tools.go` (`addFinding`)、`agent/finding_dedup_hint.go`、`traffic/`（MITM 录制与存储）、`server/triggers.go`（`report_finding` 触发器）
- **下游**：`db/finding_traffic.go`、`server/finding_report.go`、`server/finding_retests.go`、`server/finding_cases.go`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 纯 Go 确定性验真器 | `evidence/verifier.go`, `agent/tools.go` | `Verifier.Verify`, `verifyPoCTool` |
| 同源多别名非阻塞软提醒 | `agent/finding_dedup_hint.go`, `agent/tools.go` | `detectSameOriginFindingHint`, `extractFindingOriginSignals` |
| 身份响应差异比对 | `traffic/identity_diff.go` | `IdentityDiff` |
| 漏洞事务写入与工作流 | `agent/finding_recorder.go`, `agent/finding_workflow.go` | `FindingRecorder`, `findingRefsFromHint` |
| 下游报告、复测与触发器 | `server/finding_report.go`, `server/finding_retests.go`, `server/orchestration.go` | `reporterToolCallMessage`, `migrateReporterWorkflow` |
| 流量录制与归档 | `traffic/traffic.go`, `traffic/evidence.go` | MITM Proxy / Blob 存储 |

## 6. 关联约束与边界

- **关联不变量**：`INV-006`、`INV-008`、`INV-009`
- **当前能力边界**：`verify_poc` 依赖明确构造的验证规约，复杂多步状态机业务逻辑漏洞仍需下游 Retester 或人工结合完整复现包核验。

## 7. TODO：异步 Finding Verifier（误报筛查与组合利用联动）

> **状态**：`TODO（尚未实现）` — 当前 `report_finding` 落库后直接触发 `Reporter` 写报告，`retester` 仅支持人工手动触发。

- [ ] **插入异步筛查层（不阻塞 Worker）**：将下游链路升级为 `Worker.report_finding(pending)` → `Finding Verifier（异步）` → `仅 confirmed 触发 Reporter 写报告与推送`，通过配置开关按需启用，复用 `findings.status`、`verify_poc`、`finding_retests` 与 `finding_cases`。
- [ ] **第 1 层 · 纯 Go 确定性快筛（0 Token）**：同源 IP/端点/漏洞类自动归并 `duplicate`；对支持的类型自动跑 `evidence/verifier.go` 正负对照，秒杀 SPA 200 壳、占位符密钥与时间抖动假阳性。
- [ ] **第 2 层 · 轻量证伪型 Agent（硬上限 6~8 步 / 90s）**：独立上下文以“先假设误报、尝试推翻”执行，独立小并发（`1~2`）防抢占主循环配额；输出 `confirmed` / `duplicate` / `false_positive` / `inconclusive` 四态（仅拿到确凿证伪依据才判 `false_positive`，防误杀真洞）。
- [ ] **双向回写 Planner & 收窄 Dreamer 职责**：`confirmed` 顺手提取利用原语（`primitive`）与跨洞/跨资产组合机会（`chain_opportunity`），命中即发幂等 `verifier_chain_hint` 唤醒 Planner（Verifier 自身不深挖组合链）；`false_positive` 同步降级节点并附 1 句证伪原因避免 Planner 误判达标；Dreamer 专注无洞期全局拾遗、事实冲突与换面建议。
