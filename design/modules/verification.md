# Verification & Reporting 模块（漏洞优先入库、同源软去重、确定性验真与报告）

## 1. 设计目的

将**一线漏洞挖掘（Worker）**与**流量关联补绑、纯 Go 确定性复现验真、Markdown 报告成文（下游 Reporter / Retester）**解耦：既保证 Worker 拿到实锤漏洞后第一时间落库不丢成果（同源多别名仅做非阻塞软提醒），又通过纯 Go 确定性验真器排除 SPA 200 壳、占位符密钥、LB 漂移与时间抖动假阳性。任务级目标验收由 Planner 核对本任务 `confirmed` 证据后直接通过 `prove_goal` 完成。

## 2. 数据流

```mermaid
flowchart LR
    W["Worker<br/>report_finding (pending, 零阻塞)"] --> FR["findingRecorder<br/>事务写 finding + exploration_node"]
    FR -->|auto_verify_findings=true| FV["异步 Finding Verifier<br/>① 纯Go同源去重/verify_poc<br/>② 6步/90s证伪型复核"]
    FV -->|confirmed| RP["Reporter Agent<br/>读取流量 + verify_poc + 成文"]
    FV -. "confirmed 且可串链" .-> PL["Planner<br/>verifier_chain_hint"]
    FV -. "false_positive 证伪" .-> PL
    FR -. 人工启动 .-> RT["Retester Agent<br/>独立复测 + verify_poc / diff_identity"]
    MITM["MITM 录包代理<br/>traffic/"] --> FT["finding_traffic 绑定<br/>版本一致性校验"]
    RP --> FT
    RP --> VP["8 模式纯 Go 确定性验真器<br/>evidence/verifier.go · verifier_oob.go"]
    RT --> VP
    RP --> MD["CVSS 3.1 + 6模板 / DOCX / Fail-Closed 交付<br/>evidence/cvss.go · report/"]
    FV -. "confirmed 自动脱敏沉淀" .-> KB["knowledge/learned/<br/>通用机理卡 + KNOWLEDGE_INDEX.txt"]
```

## 3. 核心能力

1. **优先入库与同源软提醒（Ingest-First）**：`report_finding` 在 Worker 端不以流量绑定完整度或 `verify_poc` 作为阻塞门禁，避免 Worker 耗尽步数丢洞；落库后通过 `detectSameOriginFindingHint`（[agent/finding_dedup_hint.go](../../agent/finding_dedup_hint.go)）检测本任务是否存在同源 IP/端点同类漏洞，返回非阻塞 `possible_same_origin_hint` 软提醒。
2. **异步两段式 Finding Verifier（`server/finding_verifier.go` · 通过 `auto_verify_findings` 开关启用）**：
   - 独立小并发池（上限 `2` 槽，`Server.Close()` 优雅排空），不阻塞 Worker 也不抢占主循环配额；开启后仅 `confirmed` 漏洞触发 `Reporter` 写报告。
   - **第 1 层（纯 Go 0-Token 快筛）**：同任务同源 IP/端点/漏洞类自动标记 `duplicate`；读取节点 `verify_spec` 或由绑定流量自动推导规约，跑 `evidence/verifier.go` 确定性正负对照，直接裁决 `confirmed` 或 `false_positive`。
   - **第 2 层（轻量证伪型 Agent）**：独立干净上下文、硬上限 `6` 步 / `90s`，以“先假设误报、尝试推翻”审慎核验；缺失客观证伪依据时防误杀降级为 `inconclusive`（保留 `pending`）。
   - **双向回写 Planner**：`confirmed` 时提取利用原语（`primitive`）与跨洞/跨资产组合线索（`chain_opportunity`），命中即发幂等 `verifier_chain_hint` 唤醒 Planner；`false_positive` 时同步写明证伪原因并发送 `verifier_disproved` 唤醒 Planner，避免假高危误导达标判定。
3. **纯 Go Proof-Carrying 确定性验真器（`verify_poc` · 8 模式 · 0 LLM）**：
   - 专属绑定给下游 `reporter` / `retester`；
   - 支持 **8 种确定性验证模式**：`idor_triplet`、`cors`、`open_redirect`、`secret_leak`、`http_replay`、`boolean_blind`、`time_blind`，以及 v2.8 新增的 **`oob_callback`**（对接原生 `oast.Manager` HTTP/DNS HMAC 回调）；
   - 配套 **真并发竞态探测（`evidence/race_probe.go`）**：支持 `http1_last_byte_barrier` 与 `http2_single_conn_barrier` 同步屏障及 Body-only SHA-256 去噪聚类。
4. **FIRST CVSS 3.1 评分自动落库与企业级 SRC 交付体系（`evidence/cvss.go` + `agent/src_tools.go` + `report/`）**：
   - `cvss_evaluate`（`NewCVSSEvaluateToolWithPG`）按 FIRST 精确整型 5 位小数 Roundup 计算、强制 8 项基础指标理由，并在传入 `finding_id`（兼容 `finding_node_id` 回退）时自动将 `cvss_vector`/`cvss_score`/`cvss_reasons`/`cwe_id`/`strong_signature` 持久化至 `findings` 表并即时返回跨任务重洞碰撞预警；有效严重度按验证状态自动封顶（`confirmed` 10.0 / `pending` 6.9 / `possible` 3.9）；
   - Reporter 默认提示词与触发消息（`reporter_prompt_inline_poc_v4` / `reporter_trigger_cvss_v2`）强制写报告前先调用 `cvss_evaluate` 落库，同时约束 `low`/`info` 保持精炼、影响评估严格受限于目标真实部署架构与实测边界（禁套用公有云抢注模板或拿空列表/JS推断夸大定级）；
   - 冻结前领域证据契约 Lint（国内/海外双档：IDOR ≥2 身份、JSON-only XSS 运行时证明、未清理脏对象阻断）；
   - 6 套国内外 SRC/赏金模板、版本历史（Draft → Freeze）、平台提交与复审反馈台账、Fail-Closed 认证与自定义规则脱敏（0 命中阻断）、纯 Go 原生 `.docx` / 一洞一 Word `.zip` / HAR 1.2 / Raw HTTP，以及抗解压炸弹/软链穿越/密钥剥离的 `.tar.zst` 团队交接包。
5. **确认漏洞动态脱敏经验沉淀（`agent/kb_distill.go`）**：漏洞状态变为 `confirmed` 后，自动回溯探索图因果链并脱敏域名/IP/JWT/Cookie/Token，提炼 `scope: generic` 通用机理卡写入 `knowledge/learned/` 并刷新 `KNOWLEDGE_INDEX.txt`。
6. **跨身份响应差异比对（`diff_identity` / `identity_diff`）**：既支持离线已录流量比对，也支持 v2.8 主动多密封身份重放与去噪 JSON 结构差分（`traffic/structural_diff.go`）。
7. **可切换 MITM 全量录包与透明身份/加签脱敏 Hook**：默认开启全量 MITM 录包；`traffic/proxy_hooks.go` 支持 `X-Bterx-Identity` / `X-Bterx-Mutator` 透明注入并在归档与 FTS5 写入前完成敏感值脱敏。
8. **报告版本一致性校验**：`update_finding_report` 强制校验 `evidence_version`，防止证据更新后报告内容静默过期。

## 4. 上下游依赖关系

- **上游**：`agent/tools.go` (`addFinding`)、`agent/finding_dedup_hint.go`、`traffic/`（MITM 录制与存储）、`server/triggers.go`（`report_finding` 触发器）
- **下游**：`db/finding_traffic.go`、`server/finding_report.go`、`server/finding_retests.go`、`server/finding_cases.go`

## 5. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| 异步两段式 Finding Verifier | `server/finding_verifier.go`, `server/scheduler.go` | `EnqueueFindingVerification`, `fastScreenFinding`, `runSemanticFindingVerifier`, `applyFindingVerificationResult` |
| 纯 Go 确定性验真器 | `evidence/verifier.go`, `agent/tools.go` | `Verifier.Verify`, `NewVerifyPoCTool` |
| 同源多别名非阻塞软提醒 | `agent/finding_dedup_hint.go`, `agent/tools.go` | `detectSameOriginFindingHint`, `extractFindingOriginSignals` |
| 身份响应差异比对 | `traffic/identity_diff.go` | `IdentityDiff` |
| 漏洞事务写入与工作流 | `agent/finding_recorder.go`, `agent/finding_workflow.go` | `FindingRecorder`, `findingRefsFromHint` |
| 下游报告、复测与触发器 | `server/finding_report.go`, `server/finding_retests.go`, `server/orchestration.go` | `reporterToolCallMessage`, `migrateReporterWorkflow` |
| 流量录制与归档 | `traffic/traffic.go`, `traffic/evidence.go` | MITM Proxy / Blob 存储 |

## 6. 关联约束与边界

- **关联不变量**：`INV-006`、`INV-008`、`INV-009`、`INV-013`
- **当前能力边界**：`verify_poc` 依赖明确构造的验证规约，复杂多步状态机业务逻辑漏洞在 Verifier 无法定论时保留 `pending`（`inconclusive`），交由下游 Retester 或人工结合完整复现包核验。
