# CHG-037：全仓 P0 + P1 运行时稳定性 Bug 批量修复（16 项）

- **日期**：2026-12-29
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「审核一下 github 上现有的最新代码 看看有无 bug 或者 安全问题」「你帮我找找那个 bug 吧 还是？」「P0 P1 修」

---

## 一、修复清单（16 项纯功能 / 稳定性 Bug）

### P0（丢漏洞 / 假完成 / 击穿熔断）
1. **Pi 崩溃/OOM 误判 `done`**（`agent/worker_pi.go`）：① 退出条件由 `(!sawAgentEnd && !promptAccepted)` 改为 `!sawAgentEnd`，防止接收 `prompt-1` 后 OOM/崩溃被误判 `ReasonCompleted` 跳过重试；② `message_end` 的 `stopReason=="error"` 且 `ErrorMessage==""` 时显式填充默认 `lastErrMsg`。
2. **漏洞/事实入库缺 `jsonbClean`/`utf8Clean` 且漏更 `updated_seq`**（`db/finding_traffic.go`、`db/exploration.go`、`db/findings.go`、`db/digest.go`）：为 `RecordFindingTx`、`addNodeContext`、`UpdateGoalPayload`、`AppendActivity(metadata)`、`AddFinding`、`AddFindingFollowUpIntent`、`AddDigest` 全面补齐 `jsonbClean`/`utf8Clean` 防含 `\x00`/非法 UTF-8 回滚丢洞；`RecordFindingTx` 与 `AddFindingFollowUpIntent` 补调 `bumpGraphSeqTx` 写入 `updated_seq`，使 Planner `delta_since_last_decision` 正常可见新漏洞。
3. **`llmpool.Pool.Complete` 失败分支误清空 24h 熔断**（`llmpool/pool.go`）：移除 `!shouldFailover(ctx, err)` 分支中的 `p.health.Pass(m.ID)`，防止 90s 超时/取消/400 毒块抹掉智谱 `1310` 熔断记录；同步将 `trimErr` 改为按 UTF-8 rune 截断并先用未截断原文调用 `ParseResetTime`。
4. **`llmpool.Registry.TripUntil` 覆盖长冷却**（`llmpool/health.go`）：与已有 `st.OpenUntil` 取 `max`，避免在途并发普通错误把 24h 冷却打回 5m/30m。
5. **`piLLMProxy` 透传 `Accept-Encoding` 与备选第 2 轮 `idx==0` 失效**（`server/pi_llm_proxy.go`）：① 上游请求剥离客户端 `Accept-Encoding` 并设 `Accept-Encoding: identity`，消除压缩 429/1310 错包乱码与 PG 落库异常，同时对 `errBody` 做 UTF-8/NUL 清洗；② `piProxyCandidate` 新增 `isBackup` 标记，`rewriteRequestForCandidate` 按 `idx > 0 || cand.isBackup` 判定故障转移，修复主配置熔断后第 2 轮备选不再剥离 `reasoning_effort: "max"` 触发 400。
6. **Jev 超时饿死 LLM 二审**（`intercept/judge_retry.go`、`server/intercept.go`）：配置 `SecondaryProfileID > 0` 时，外层 `attemptCtx` 预留双阶段超时（`2×TimeoutSeconds`），一审 Jev 独立使用单阶段子上下文 `jevCtx`，保证 Jev 超时后外层 `ctx` 仍存活并立即切入 LLM 二审及正确记录 Jev 用量。

### P1（高频功能失效 / 死锁 / 配置静默清空）
7. **编辑任意 LLM 配置静默清零 `max_concurrency`**（`server/server_mgmt.go`、`web/src/lib/types.ts`、`web/src/lib/api.ts`、`web/src/app/(main)/system/llm/page.tsx`）：后端 `pgSaveProfile` 增加 `*int` 指针字段保留旧值；前端补齐 `max_concurrency` 类型、表单项「最大并发」与保存透传。
8. **`PeekIntentEvidence` 相对路径漏读 100% `verified_artifacts`**（`agent/peek_evidence.go`）：将相对 `art.Path` 正确拼接至 `<taskDir>/i<intentID>` 下再做边界校验；Fallback #3 同步支持宿主机 Pi 会话文件 `<workDir>/pi-sessions/exp<expID>-worker-i<id>*.jsonl`。
9. **PG 事务 AB-BA 死锁（`SQLSTATE 40P01`）**（`db/supervisor.go`、`db/graph_upgrades.go`）：`RetractFact` 与 `SupersedeFactStandalone` 均先锁 `explorations(id) FOR UPDATE` 再锁 `exploration_nodes`，统一全仓加锁顺序。
10. **无启用触发器时 `Scheduler.step()` 提前返回停摆 `auto_verify_findings` 与 5 个水位线**（`server/scheduler.go`）：移除 `if len(triggers) == 0 { return }` 提前返回（仅跳过 `fireIntervals`）。
11. **`EscalateWork` 与 Worker 领取竞态致双 Worker 并发执行同一意图**（`server/engine.go`、`db/supervisor.go`）：① `EscalateIntentModel` 改为事务内 `FOR UPDATE` 校验状态并原子更新；② `Engine` 增加 `claimedWork` 与 `pendingEscalate`，在 `claimNext` 后立刻占位并阻止 `EscalateWork` 误翻回 `open`，在 `registerWork` 时即时投递 `AbortEscalateRelay`；对真正僵尸 `running` 节点在 CAS 冲突时重读最新状态再入队。
12. **已 `done` 限时任务复活后 `deadlineCoordinator` 不再启动**（`server/engine_timeout.go`）：`e.coordStarted` 改为存储唯一协程 token 并在退出时 `defer CompareAndDelete(t.ID, token)`。
13. **3 项 DB 持久化边界 Bug**（`db/assets.go`、`db/task_cleanup.go`、`db/findings.go`）：① `marshalStringArray` 先转义 `\` 再转义 `"` 并清洗 UTF-8，`marshalJSONBArray` / `PageTitle` 补齐清洗；② `FailTaskCleanup` 改按 UTF-8 rune 截断防 PG `22021` 死循环；③ `ResolveFindingReportConversation` 改用非数字边界正则 `~*` 防止 `finding#1` 错绑 `finding#10`/`#123`。
14. **`FindingVerifier` 覆盖人工定级与 Stage-1 并发误杀真洞**（`db/notification.go`、`server/finding_verifier.go`）：① 新增 `SetFindingStatusIfPendingWithNotify` 在事务内做 `status='pending'` CAS；② `detectSameOriginDuplicateFinding` 仅对照已 `confirmed` 漏洞去重且跳过根路径 `"/"` 误撞，`findingOriginSignature` 优先取首个非根路径 URL。
15. **无全局默认 LLM（仅按 Agent 绑定模型）时触发器与报告被静默丢弃**（`server/conversations.go`、`server/finding_cases.go`）：将 `s.chatAgentRef() == nil` 改为 `s.resolveChatAgent(...) == nil`。
16. **`goal_gate` 否定词过吞 & 内置 `DELETE` 规则不匹配 JSON**（`agent/goal_gate.go`、`db/db.go`）：① `reNegatedClause` 收窄为显式危级排除短语，防止 `"非登录态"` / `"非法越权"` / `"no auth bypass"` 清空门禁；② `[内置] 脚本中声明 HTTP DELETE 方法` 正则兼容 `['"]?method['"]?\s*[:=]\s*['"]DELETE['"]` 并新增幂等 `seedDefaultInterceptRulesV4` 自动升级存量库未修改的内置规则。

---

## 二、验证与状态

- **新增回归单测**：`llmpool/chg037_regression_test.go`、`intercept/judge_retry_secondary_test.go`、`agent/peek_evidence_regression_test.go`、`agent/goal_gate_test.go`（追加 3 组用例）、`db/chg037_regression_test.go`、`server/chg037_regression_test.go`。
- **验证命令与状态**：
  - `cd web && npx tsc --noEmit && npm run build:static` 并同步 `server/webui/dist`：`已通过测试`（34/34 静态页）
  - `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：`已通过测试`
  - 临时 PG `go test -p 1 -race -count=1 ./llmpool ./intercept ./db ./agent` + 全量 `./server`：`已通过测试`（`llmpool 1.9s`、`intercept 4.6s`、`db 24.0s`、`agent 18.4s`、`server 80.0s`，0 failures / 0 data races）
  - `-tags embedui` 本地临时 PG 启动验证 `/`、`/system/llm/`、`/api/health` HTTP `200`：`已通过测试`
- **回退方式**：`git revert <commit>`（`seedDefaultInterceptRulesV4` 仅更新未修改的内置规则模式，向下兼容）。
