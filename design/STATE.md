# BTERX 项目当前状态与待办清单（STATE · v2.6）

- **当前版本标签**：`design-v2.6`（收紧任务动态续时硬顶：单次 ≤10m、单任务最多 2 次、累计封顶 `clamp(timeout/3, 5m, 15m)`，避免单任务无限顺延挤爆多任务排期）
- **最后更新**：2026-12-21
- **运行状态**：本机 `http://127.0.0.1:8787` 与蓝旭 `https://artex.nenuctf.pw` 均已带 `-tags embedui` 运行 `design-v2.6`（PG 迁移标志 `src_planner_funnel_v14` 生效）。

## 1. 当前阶段

基于 `artex.nenuctf.pw` 连续 15 小时真实长跑的日志与数据库复盘，完成了 `v2.2` 的 4 项精准减负与修 Bug 改造（[CHG-003](changes/CHG-003-v2.2-overnight-fixes.md) / [ADR-006](decisions/ADR-006.md)），并同步更新本机、蓝旭线上与 GitHub `docs/design-git`（`v2.2`）。

## 2. `v2.2` 已验证的真实长跑结论（`2026-12-17 19:23` → `12-18 10:57` · 15 小时）

- **已验证表现良好的设计**：
  - **15h 零崩溃、零 Panic、零僵尸意图、零误暂停**；
  - **H6（Planner 自主 `tool_budget`）初步正向**：Task #34 一夜新建 146 条意图 **100%** 由 Planner 自定预算（`30~300` 次），144 条全部正常 `done`（0 条 `exhausted`）；
  - **H7（退役 `WORKPAD.json`）初步无损**：`PLANNER_MEMO.md`（654 字节三段极简交接）与 `briefs/asset_*.md` 稳定沉淀，`steer_work`（6 次）与 `escalate_work`（5 次）比例健康；
  - **WorkBuddy 8789 反代修复生效**：15h 完成 11,252 次全 `200 OK`，TLS Bridge 零掉线，`cn` 401 清零。
- **已暴露并完成修复的 4 项问题（`v2.2`）**：
  - [x] **退役独立 Reviewer（H5 证伪）**：实战中 8 次提审全撞 16 轮上限未裁决，净收益为负；已删除 `agent/reviewer.go`/`server/reviewer.go`、停用 DB `reviewer` Agent，将 `prove_goal` 交回 Planner 直接核对；顺手清理 `settleWrapUpPrompt` 残留的 `update_workpad` 提示词。
  - [x] **修复 Dreamer 长跑双 Bug**：用 `truncateUTF8Bytes` 修复中文 UTF-8 字节截断导致的 `invalid or cross-task source`；改用 `lastMaxFactID` 彻底解除老任务 >120 条 fact 永久卡死（`-race` 回归单测 PASS）。
  - [x] **冷图后台压缩切快模型 + 分批限块**：`pl.SetCompactor` 优先走 `subtaskFastProvider` 快模型；单轮限压 `6` 块、单块 `90s` 超时、总 `8m`，且 `major()` 仅作废本轮覆盖到的旧摘要，解决一夜 12 次 `context deadline exceeded`。
  - [x] **同源 IP 多域名防拆洞**：Worker/Planner 提示词与 `report_finding` 描述明确合并同源多别名漏洞；新增 `detectSameOriginFindingHint` 返回非阻塞 `possible_same_origin_hint` 软提醒（`-race` 单测 PASS）。
- **`v2.2` 22 小时过夜复盘与 `v2.3` 修复（`2026-12-18 11:18` → `12-19 10:02`）**：
  - **已确认生效**：22h 零崩溃、零 `pi-llm-proxy` 报错、内存峰值从 `5.7G` 降至 `2.6G`；冷图后台压缩超时从 12 次直降至 **0 次**；Dreamer 彻底解除 UTF-8 报错与 120 上限卡死，正常触发 70 次。
  - [x] **修复 Dreamer 思考模型 `max_tokens` 截断（`v2.3`）**：[agent/dreamer.go](../../agent/dreamer.go) 补传 `Thinking: "disabled"` 并将 `MaxTokens` 从 `2048` 提升为 `4096 → 8192` 自动升档（解决 `deepseek-v4.1-flash` 70 次因思考耗尽 2048 触发 `incomplete or non-text completion`），同时在报错中打印具体 `stop` 原因；顺手清理 `server/engine.go` `[Escalation]` 日志残留的旧 `WORKPAD` 文案（`-race` 单测 PASS）。
- **工具目录大扫除与活跃精简（`design-v2.4` · `src_planner_funnel_v12`）**：
  - [x] **活跃 Agent 减负**：从 `worker` / `mainagent` 解绑重复的 `record_intelligence`（统一收口至 `save_material` / `list_materials` / `get_material`），从 `worker` 解绑 `search_all_worker_traces`，清除 `planner` 在 DB 里的 4 个无效假绑定（`report_finding` / `add_company_scope` / `add_task_scope` / `get_finding_traffic`），并刷新 `escalate_work` 描述移除旧 `WORKPAD` 字样。
  - [x] **清理 `/system/tools/` 17 条退役/僵尸内置工具**：停止在启动时种子化 `supervisor_*` 与 `chain_review_*`，并从 PG `tools` 表一次性清除 17 条退役内置工具（`update_workpad` / `get_worker_workpad` / `request_goal_review` / `reject_goal_review` / `triage_assets` / `update_playbook` / `goal_met` / `chain_review_snapshot` / `chain_review_publish` / 7 个 `supervisor_*` / `record_intelligence`）。
- **PACEbench 实战复盘与防死磕迭代（`design-v2.5` · `src_planner_funnel_v13`）**：
  - [x] **种子意图短天花板（`seed_first_intent`）**：[server/server.go](../../server/server.go) 下发种子意图时显式写入 `seed=true`、`tool_budget=100`、`run_seconds=900`（15m 硬墙钟上限），且 `shouldRenewWorkerLease` 禁止种子意图自动续租（`0` 次）；简单题仍 1~3 分钟秒杀，复杂题 15m 内必交回 Planner 拆多 Worker 正交路线。
  - [x] **收紧普通意图自动续租与动态续时口径**：[server/watchdog.go](../../server/watchdog.go) 将无 Finding 产出的普通意图自动续租上限从 `3` 次降为 **`1` 次**（已产出实锤 Finding 保留最多 **`2` 次**）；同步收紧 `extend_task_deadline` 工具说明并刷新 PG（禁仅凭常规信息泄露/低价值枚举连续续时）。
  - [x] **15m 复查闹钟补派正交线**：[agent/planner.go](../../agent/planner.go) 在 `progress_checkin` 触发文案中明确告知 Planner：若仍有空闲 Worker 槽（`worker_slots.idle > 0`），可直接 `add_intent` 补派第二条机理正交意图并行推进。
  - [x] **Dreamer 单条宽容过滤**：[agent/dreamer.go](../../agent/dreamer.go) 改为逐条校验每条提案（超出 6 条截断、单条 kind/引用不合格仅跳过该条并记录 `DroppedCount`，保留所有合法原文引用提案，避免 1 条瑕疵整包作废 6 条）。过夜实测 `#71596` 得分由 `86.63` 升至 **`93.80`（47/50 Flag）**，Dreamer 成功产出 `34` 次（其中 `13` 次由单条过滤救回，成功率 `94.4%`），0 崩溃、0 冷图超时、0 限流错误。
- **动态续时硬顶防排期膨胀（`design-v2.6` · `src_planner_funnel_v14`）**：
  - [x] **收紧 `extend_task_deadline` 物理硬上限**：针对 `#71596` 过夜出现 41 次动态续时（单题连延 5~7 次将 45m 拉成 90m，挤占后续排期），[db/tasks.go](../../db/tasks.go) 将 `MaxDeadlineExtensionStepSeconds` 降至 `600s`（10m）、`MaxDeadlineExtensionCap` 改为 `clamp(timeout/3, 300s, 900s)`（累计封顶 15m）；[server/engine_timeout.go](../../server/engine_timeout.go) 增加单任务调用次数硬顶 `maxDeadlineExtensionsPerTask = 2`，并刷新 PG 工具描述。

## 3. 下一步待办

- [ ] **观察 `v2.2` 下一轮长跑验证**：重点确认 Dreamer 在 >120 条 fact 的长任务上正常产出 6 类提案、`[compaction]` 超时归零、以及同源多别名拆洞比例显著下降。
- [ ] **补全端到端 SRC 对照评测表（[EXP-002](experiments/EXP-002-v1-vs-v2.md)）**：记录相同目标下的真实有效高/中危漏洞数、总耗时与总花费。
- [ ] **决定工作区遗留改动归属**：本地 `feat/src-planner-refactor` 工作区仍完整保留着早先独立的 `findings_by_severity` + `list_findings` 过滤改动（`agent/tools.go` 5 hunk + `agent/findings_severity_test.go`），可按需合入下一版增强 Planner 核对多漏洞数量的能力。
- [ ] **修复 3 个历史遗留无关单测**：`TestCaptureApprovalLifecycle`、`TestGraphOverviewExpandsAssociatedCompanyScope`、`TestFindingWorkflowAutoHintToPlannerAndSetting`。

## 4. 已定型的设计共识

- **Pi RPC 与 Norma 双 Worker 运行时均保留**（默认 Pi RPC，`ARTEX_WORKER_RUNTIME=norma` 回退）。
- **任务物料/凭据库（`list_materials` / `get_material` / `save_material`）保持按需可选**。
- **不再重踩的方案**：`triage_assets` 漏斗、`update_playbook`、`WORKPAD.json` 双写、**独立目标 Reviewer 把关 Agent（V2 实测净收益为负已退役）**、默认自动注入离线机理卡/备注、Worker 端硬卡 `verify_poc`、省略 `-tags embedui` 编译部署。
