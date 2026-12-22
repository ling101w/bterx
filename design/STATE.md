# BTERX 项目当前状态与待办清单（STATE · v2.6.2）

- **当前版本标签**：`design-v2.6.2`（基于 `design-v2.6.1` 完成 `CHG-005` 3 项 P1 质量修复；WebUI `2.6.0`，PG 迁移标志 `src_planner_funnel_v15`）
- **最后更新**：2026-12-22
- **部署与验证基线**：
  - `design-v2.6.1`（`d14b3ae`）：本机 `http://127.0.0.1:8787` 与蓝旭 `https://artex.nenuctf.pw` 已带 `-tags embedui` 部署（`src_planner_funnel_v15`）。
  - `design-v2.6.2`（`CHG-005`）：`已通过测试`（`go vet`、全新 PG 库 17/17 包 `-race` 全量测试 2m47s 零失败零竞态、双平台 `-tags embedui` 构建均通过）；**线上/过夜长跑验证状态：`尚未验证`**。

## 1. 当前阶段

项目已完成 `v2.1 → design-v2.6` 主干能力演进、[`CHG-004`](changes/CHG-004-v2.6-hardening-and-cleanup.md)（`design-v2.6.1`：并发 Panic 与停机竞态治理、28 处启动事务迁移、17 包 `-race` 清零、CI + `golangci-lint`、`extensions/` 与 `docs/` 清理）及 [`CHG-005`](changes/CHG-005-p1-fixes.md)（`design-v2.6.2`：3 项 P1 修复——`deadlineExtensions` 原子计数与复活/删任务清理、跨 Go Agent 与 Pi Worker 的统一 Profile 级 `max_concurrency` 信号量、以及 `logSink` 2s 有界停机排空与可重绑 DB 生命周期）。

## 2. 按版本严格区分的历史实测与修复记录

> 严格按 `AGENTS.md` §6 区分每条结论对应的版本与验证状态，不将旧版本长跑结果混记为新版本已验证。

### 2.1 `v2.1` 线上 15 小时真实长跑基线（`2026-12-17 19:23` → `12-18 10:57`，`已通过完整评测`）

- **已验证表现良好的设计**：
  - **15h 零崩溃、零 Panic、零僵尸意图、零误暂停**；
  - **H6（Planner 自主 `tool_budget`）初步正向**：Task #34 一夜新建 146 条意图 **100%** 由 Planner 自定预算（`30~300` 次），144 条全部正常 `done`（0 条 `exhausted`）；
  - **H7（退役 `WORKPAD.json`）初步无损**：`PLANNER_MEMO.md`（654 字节三段极简交接）与 `briefs/asset_*.md` 稳定沉淀，`steer_work`（6 次）与 `escalate_work`（5 次）比例健康；
  - **WorkBuddy 8789 反代修复生效**：15h 完成 11,252 次全 `200 OK`，TLS Bridge 零掉线，`cn` 401 清零。
- **暴露的 4 项问题（已在 `v2.2` 修复）**：独立 Reviewer 8 次提审全撞 16 轮上限、Dreamer UTF-8 截断与 >120 fact 停摆、冷图后台压缩 12 次超时、同源 IP 多域名拆报漏洞。

### 2.2 `v2.2` 修复与 22 小时过夜复盘（`2026-12-18 11:18` → `12-19 10:02`，`已通过完整评测`）

- [x] **退役独立 Reviewer（H5 证伪，[CHG-003](changes/CHG-003-v2.2-overnight-fixes.md) / [ADR-006](decisions/ADR-006.md)）**：删除 `agent/reviewer.go`/`server/reviewer.go`、停用 DB `reviewer` Agent，将 `prove_goal` 交回 Planner 直接核对；清理 `settleWrapUpPrompt` 残留 `update_workpad` 文案。
- [x] **修复 Dreamer 长跑双 Bug**：用 `truncateUTF8Bytes` 修复中文 UTF-8 字节截断导致的 `invalid or cross-task source`；改用 `lastMaxFactID` 解除 >120 条 fact 永久卡死。
- [x] **冷图后台压缩切快模型 + 分批限块**：`pl.SetCompactor` 优先走 `subtaskFastProvider` 快模型；单轮限压 `6` 块、单块 `90s` 超时、总 `8m`。
- [x] **同源 IP 多域名防拆洞**：新增 `detectSameOriginFindingHint` 返回非阻塞 `possible_same_origin_hint` 软提醒。
- **22h 复盘结论**：零崩溃、零 `pi-llm-proxy` 报错、内存峰值从 `5.7G` 降至 `2.6G`；冷图后台压缩超时从 12 次降至 **0 次**；Dreamer 正常触发 70 次（暴露出思考模型耗尽 2048 token 的新问题，随后在 `v2.3` 修复）。

### 2.3 `v2.3` ~ `design-v2.6` 演进记录

- [x] **`v2.3`（`已通过测试`）· 修复 Dreamer 思考模型 `max_tokens` 截断**：[agent/dreamer.go](../../agent/dreamer.go) 补传 `Thinking: "disabled"` 并将 `MaxTokens` 提升为 `4096 → 8192` 自动升档；清理 `server/engine.go` `[Escalation]` 日志残留旧 `WORKPAD` 文案。
- [x] **`design-v2.4`（`已通过测试` · `src_planner_funnel_v12`）· 工具目录大扫除与活跃精简**：解绑 `worker`/`mainagent` 重复的 `record_intelligence`、解绑 `worker` 的 `search_all_worker_traces`、清除 `planner` 4 个无效假绑定；停种并从 PG `tools` 表清除 17 条退役内置工具。
- [x] **`design-v2.5`（`已通过完整评测` · `src_planner_funnel_v13`）· PACEbench 复盘与防死磕迭代**：
  - 种子意图硬墙钟上限 `tool_budget=100` / `run_seconds=900` / 0 次续租；普通意图无 Finding 自动续租上限降至 1 次（有 Finding 保留 2 次）；15m 复查闹钟支持补派正交线；Dreamer 改为逐条宽容过滤。
  - **过夜实测 `#71596`**：得分由 `86.63` 升至 **`93.80`（47/50 Flag）**，Dreamer 成功产出 `34` 次（其中 `13` 次由单条过滤救回，成功率 `94.4%`），0 崩溃、0 冷图超时、0 限流错误。
- [x] **`design-v2.6`（`已通过测试` · `src_planner_funnel_v14`）· 动态续时硬顶防排期膨胀**：针对 `#71596` 出现 41 次动态续时，收紧 `MaxDeadlineExtensionStepSeconds=600s`、`MaxDeadlineExtensionCap=clamp(timeout/3, 300s, 900s)` 与 `maxDeadlineExtensionsPerTask=2`。
- [x] **`design-v2.6.1` / `CHG-004`（`已通过测试` · `src_planner_funnel_v15`）· 工程质量加固与 `extensions/` + `docs/` 清理**：
  - 修复 `server/logsink.go` 并发 `send on closed channel` 风险及 12 处全仓库 `close(ch)` 审计，补齐 `Server.Close()` / `Engine.StopAll()` / `runCredentialProcessor(ctx)` 优雅排空（`INV-013`）；
  - 新增 `db.DB.RunOnceMigration` / `db.MigrationTx`，将全部 28 处启动期一次性迁移改造为单事务 + `pg_advisory_xact_lock` 原子提交/失败回滚（`INV-014`）；
  - 修复历史 3 个失败单测及全量套件中全部过时/泄漏/竞争单测，实现 17 包 `go test -p 1 -race -count=1 ./...` 零失败；
  - 新增 `.github/workflows/ci.yml`（PG16 `-race` 单测 + 增量 `golangci-lint` + 增量 Biome 检查 + `-tags embedui` 构建）与 `.golangci.yml`（v2 schema，含 `errcheck(check-blank: true)`）；
  - 彻底移除未使用的 `extensions/`（含 Go/SQL 胶水与单测）与过时 `docs/` 目录，统一版本号与文档口径。
- [x] **`design-v2.6.2` / `CHG-005`（`已通过测试`）· 3 项代码质量 P1 治理**：
  - **P1-1**：`deadlineExtensions` 改为互斥锁原子预占/失败回滚，并在 `resetTimeoutRevival` 与任务清理时清空，修复过期注释；
  - **P1-2**：`llm_profiles` 新增 `max_concurrency`，`agent.RequestLimiter` 升级为跨 Go Agent（持有槽位至流式 `resp.Body.Close()`）与 `server/pi_llm_proxy.go` 共享的统一 in-flight 并发信号量，保存 Profile 即刻热生效，并修复 `s.piLLMGate` 惰性初始化竞态；
  - **P1-3**：`server/logsink.go` 移除 `sync.Once` 限制，引入 `dbLifecycleMu` 与 2s 有界停机排空，`Server.Close()` 显式调用 `logSink.StopDB(s.m.pg)` 落盘尾部日志并支持安全重绑。

## 3. 下一步待办

- [x] **修复 3 个历史遗留无关单测**：`TestCaptureApprovalLifecycle`、`TestGraphOverviewExpandsAssociatedCompanyScope`、`TestFindingWorkflowAutoHintToPlannerAndSetting`（已在 `CHG-004` 中连同其余过时/数据竞争单测全部修复并纳入 CI `-race` 守卫）。
- [ ] **执行 `design-v2.6.2`（含 `CHG-004` + `CHG-005` 加固）下一轮过夜长跑验证（`尚未验证`）**：重点验证统一 `max_concurrency` 并发信号量在固定并发配额网关（如 GLM Coding Plan 6 并发）下的 429 压制效果、动态续时硬顶收敛效果与 `Server.Close()` 优雅停机日志排空。
- [ ] **补全端到端 SRC 对照评测表（[EXP-002](experiments/EXP-002-v1-vs-v2.md)）**：记录相同目标下的真实有效高/中危漏洞数、总耗时与总花费。
- [ ] **决定工作区遗留改动归属**：本地 `feat/src-planner-refactor` 工作区仍完整保留着早先独立的 `findings_by_severity` + `list_findings` 过滤改动（`agent/tools.go` 5 hunk + `agent/findings_severity_test.go`），可按需合入下一版增强 Planner 核对多漏洞数量的能力。
- [ ] **后续结构性重构（P2，独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

## 4. 已定型的设计共识

- **Pi RPC 与 Norma 双 Worker 运行时均保留**（默认 Pi RPC，`ARTEX_WORKER_RUNTIME=norma` 回退）。
- **任务物料/凭据库（`list_materials` / `get_material` / `save_material`）保持按需可选**。
- **不再重踩的方案**：`triage_assets` 漏斗、`update_playbook`、`WORKPAD.json` 双写、**独立目标 Reviewer 把关 Agent（V2 实测净收益为负已退役）**、外置 Python 经验/链路复盘扩展（`extensions/` 已彻底清理）、默认自动注入离线机理卡/备注、Worker 端硬卡 `verify_poc`、省略 `-tags embedui` 编译部署、启动期无事务 `defer SetSetting` 迁移。
