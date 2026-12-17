# BTERX 项目当前状态与待办清单（STATE · v2）

- **当前版本标签**：`v2`（`871269a`，基于 `v1` 完成全部 6 项评审拍板改造）
- **最后更新**：2026-12-17
- **本地运行状态**：本机 `http://127.0.0.1:8787`（proxy `127.0.0.1:8788`）已带 `-tags embedui` 运行 `v2`；PG 迁移标志 `src_planner_funnel_v10`、`planner_prompt_src_commander_v10`、`worker_prompt_compact_v7` 与 `reviewer` 独立纯只读结案把关官 Agent/工具绑定全部生效。

## 1. 当前阶段

已完成基于飞书评审结论的全部 `v2` 6 项代码改造、`-race` 测试与 `8787` 重部署，并完成本地 `design/`、GitHub `docs/design-git`（`v2` 标签）与两篇飞书云文档同步。

## 2. `v2` 待办执行情况（已全部完成并验证）

- [x] **待办 1 · 工具预算由 Planner 自主指定**：`add_intent` 暴露 `tool_budget`（30~600 次）并校验持久化；兜底档上调为 `quick 80+10` / `standard 180+15` / `deep 300+15` / `endgame 400+20`（单测 PASS）。
- [x] **待办 2 · 独立 Reviewer 结案把关官（纯只读硬隔离）**：新增 [agent/reviewer.go](../../agent/reviewer.go) 与 [server/reviewer.go](../../server/reviewer.go)；**仅在 Planner 准备宣布目标达成并关闭任务时介入**（不拦 `report_finding` 挖洞入库），Planner 禁用直接 `prove_goal` 改为 `request_goal_review`；独立 Reviewer 在进程内全新会话中仅看黑板/资产覆盖（含 `list_untested_assets`）/已录流量/轨迹做纯只读把关（`PreToolUse` 硬拦截一切命令与联网工具），并带证据水位防拉锯保护，排他裁决 `prove_goal` / `reject_goal_review`（`-race` 单测 PASS，PG 绑定生效）。
- [x] **待办 3 · 彻底退役 `WORKPAD.json`**：解绑 `update_workpad` 与 `get_worker_workpad`，移除 `graph_overview` 里的 `workpad_*` 噪声与强模型接力的弱模型 `WORKPAD` 区块，`briefs/asset_<id>.md` 自动附带工作目录真实脚本文件清单（单测 PASS，PG 绑定均清空为 `[]`）。
- [x] **待办 4 · 扩展 Dreamer 能力**：新增 `cross_subdomain_transfer`、`chain_gap_diagnosis`、`stalled_pivot_advice` 三类提案及 `asset`/`intent` 只读信源，严格保留无工具与逐字引用校验（单测 PASS）。
- [x] **待办 5 · 收紧 `PLANNER_MEMO.md` 格式**：上限缩至 600 字符，提示固定极简三段「上轮要点 / 本轮动作 / `PARKED:` 挂起触发行」（单测 PASS）。
- [x] **待办 6 · Goals 前置逻辑小工具化**：取消 Go 强制预写入，向 Goals Agent 提供 `parse_scope_targets` 与 `batch_import_scope(exclude_hosts)` 轻量小工具按需调用（单测 PASS，PG 绑定 `["goals"]`）。
- [x] **待办 7 · 文档与飞书全量同步**：本地 `design/`、GitHub `docs/design-git`（`v2`）与两篇飞书文档同步完成。

## 3. 后续待办（下一步重点）

- [ ] **跑端到端 SRC 对照评测（[EXP-002](experiments/EXP-002-v1-vs-v2.md)）**：在真实/受控 SRC 目标上记录 `baseline` / `v1` / `v2` 的真实有效高/中危漏洞数、完成目标总耗时与总花费、端到端自治度以及独立 Reviewer 拦截过早关任务/不达标结案的效果。
- [ ] **决定工作区遗留改动归属**：本地 `feat/src-planner-refactor` 工作区仍完整保留着早先独立的 `findings_by_severity` + `list_findings` 过滤改动（`agent/tools.go` 5 hunk + `agent/findings_severity_test.go`），待决定是否合入下一版。
- [ ] **修复 3 个历史遗留无关单测**：`TestCaptureApprovalLifecycle`、`TestGraphOverviewExpandsAssociatedCompanyScope`、`TestFindingWorkflowAutoHintToPlannerAndSetting`。

## 4. 尚未验证的新增假设（严禁当成已证实结论）

- **H5（独立结案把关官效果）**：纯只读 Reviewer 在 Planner 准备关闭任务时，能否有效拦截偷懒早停、覆盖不足或级别不达标的结案申请，且借助证据水位防拉锯机制不陷入无效循环？
- **H6（Planner 自主 `tool_budget`）**：Planner 是否能根据目标复杂度合理分配 `30~600` 次预算，避免简单探测乱给高预算或深挖给太少？
- **H7（退役 `WORKPAD.json` 净收益）**：去掉 `WORKPAD` 后，靠 `last_progress_note` + `briefs/` + 真实目录文件是否完全覆盖长跑续接需求、无明显信息损失？
- **H8（增强 Dreamer 实效）**：新增的跨子域迁移、缺口诊断与卡点破局建议在实战中是否确实能帮 Planner 打开新突破口？

## 5. 已定型的设计共识

- **Pi RPC 与 Norma 双 Worker 运行时均保留**（默认 Pi RPC，`ARTEX_WORKER_RUNTIME=norma` 回退）。
- **任务物料/凭据库（`list_materials` / `get_material` / `save_material`）保持按需可选**，仅多账号越权或跨子域复用凭据时使用。
- **不再重踩的方案**：`triage_assets` 漏斗、`update_playbook`、`WORKPAD.json` 双写、默认自动注入离线机理卡/备注、Worker 端硬卡 `verify_poc`、省略 `-tags embedui` 编译部署。
