# CHG-038：全仓 P2 稳定性、代理池、容器生命周期与前端体验批量修复（14 项）

- **日期**：2026-12-29
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「修了吧 修了吧 都修了」

---

## 一、修复清单（14 项 P2 稳定性与体验 Bug）

### 1. 代理测试与代理池自愈（`server/egress_probe.go`、`server/proxy_autoresume.go`、`server/proxy_pool.go`）
- **`testEgressProxy` 并发探测防直连饿死**：Check ①（直连）设独立 `12s` 子超时并与 Check ②（全局代理）并发执行，彻底解决禁直连内网环境下 4×10s 耗光 40s 总超时误判好代理不可用的问题。
- **`proxyReconnectTick` 恢复时重置代理池健康态并批量续跑**：单代理探测成功立即调 `markProxyProbe(activeID, res)` 清除 `unhealthy-cooling`（消除下一 tick 立刻重暂停的震荡），并汇总恢复全部符合条件的 `paused_by_proxy` 任务；探测改用 `serverContext(s)` 响应停机取消。
- **代理池失败防抖动与导入即测**：`handleProxyPoolFailureWithProbe` 保持并发切换后仍记账原节点（匹配单测契约）并增加 2s 内连续失败突发防抖合并；`proxyPoolTickLocked` 对 `unknown` 启用节点立即触发探测；`importProxyPool` 在 `proxyPoolTickMu` 保护下原子合并并强制首测（`proxyPoolTickLocked(true)`）；`updateProxyPool` 修改任意（含非激活冷却态）节点 URL 时重置健康/失败计数。

### 2. Socket 与容器资源泄露治理（`agent/http_send.go`、`server/customtool.go`、`traffic/stream.go`、`evidence/verifier.go`、`agent/worker_container.go`、`agent/worker_pi.go`、`agent/worker.go`、`server/engine.go`、`server/server.go`）
- **4 处 per-call `&http.Transport{}` 泄露**：全部补齐 `IdleConnTimeout: 30s` 及 `defer tr.CloseIdleConnections()`（`evidence/verifier.go` 增设 `DisableKeepAlives: true`），根除长跑 FD 与 `readLoop`/`writeLoop` 协程泄露。
- **容器模式 4 项生命周期与隔离修复**：
  - `Engine.SetTaskContainerReleaser` 接线 `StopTask` 与 `SetOnTaskTerminal`，任务终态或删除时自动调用 `TaskContainerManager.ReleaseTask` 清理常驻容器与 `/tmp/bterx-uds/*`；
  - `ReleaseTask` 等待并发 `m.creating[taskKey]` 完成再删除，`EnsureTaskContainer` 驱逐异常退出容器时同步 `docker rm -f` 并清理 `hostBridgeDir`；
  - 新增 `ReapIntentInContainer` 在意图取消/超时时扫描容器内 `/proc/*/environ` 的 `ARTEX_INTENT_TAG` 清理孤儿 `pi`/工具进程树；
  - 容器会话文件改用 `<containerAgentDir>/<sessionID>.jsonl` 取代硬编码 `session.jsonl`，同步补齐 `workerPiContainerSessionHasTranscript`，恢复强模型接力（`-rN`）隔离与断点续跑检测。

### 3. 运行时细节修复（`agent/worker_pi.go`、`agent/tool_disclosure.go`、`agent/src_tools.go`、`db/src_modules.go`、`agent/compaction.go`、`server/challenger.go`、`server/dreamer.go`、`server/engine.go`、`agent/kb_browse.go`）
- **`bterx_tools_call` 懒加载网关**：收尾阶段拆包放行 `object_lease_restore` / `record_asset_note`；`OnBeforeCall` 接入 `WithApprovalWaitObserver`/`WithReviewPathResolver`/`WithPendingScripts` 及 `settleCh`，懒加载工具进审批时正确暂停墙钟预算；跳过外层 `/hook/pre-tool` 与 `/hook/post-tool` 重复钩子与重复 `ArtifactRegistry` 注册；`tool_disclosure.go` 保留 `res.Extra`。
- **`object_lease_acquire` 防互抢与保护原始快照**：省略 `owner_worker` 时从 `tc.WorkingDir` 意图目录派生唯一 `worker-i<id>`，且 DB 冲突更新在 `restoration_status='active'` 时保留原始 `before_snapshot`。
- **`Compactor.major` 后置淘汰旧摘要**：先 `foldBlock`（返回是否真正提交），仅淘汰被成功块覆盖的旧摘要，首次撞 400 毒块/超时不再丢失有效旧摘要。
- **`Challenger` / `Dreamer` 严格守 `INV-003`**：接入 `beginTaskOperation`/`decInflight`、`execContextFor` 与 `isTerminalStatus` 前后双重守卫。
- **多模型 Pool 熔断槽位不抢单**：`workerLoop` 对 `slot.ProfileID > 0` 且熔断（且未开 `LLMPoolBindFallback`）的槽位退避等待，不再反复抢占并失败未 pin 意图。
- **`kb_browse.go` 修复 `resp.Total`**：直接赋 `len(matches)`，不再误将 `restrictedSkipped` 赋给总数。

### 4. 前端体验修复（`web/src/lib/api.ts`、`web/src/components/finding-python-poc-card.tsx`、`web/src/app/(main)/system/logs/page.tsx`）
- **`http()` 增加 `skipAuthRedirect`**：`api.login` 与 `api.changePassword` 遇 `401` 时透出后端报错文本，不再刷新清表单或把管理员踢下线。
- **Python PoC 生成防 `JSONDecodeError`**：将 `r'''...'''` 改为 `STEPS = json.loads(${JSON.stringify(stepsJson)})`，流量含 `'''` 也能直接运行。
- **系统日志页历史防截断**：实时 SSE 保留上限对齐历史翻页为 `5000` 行，且 `loadOlderHistory` 自动附带 `Authorization: Bearer`。

---

## 二、验证与状态

- **验证命令与状态**：
  - `cd web && npx tsc --noEmit && npm run build:static` 并同步 `server/webui/dist`：**`已通过测试`**（0 TypeScript 错误，34/34 静态页生成并同步至 `server/webui/dist`）
  - `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`（独立干净工作树）：**`已通过测试`**（双平台 0 警告）
  - 临时 PG `go test -p 1 -race -count=1 ./llmpool ./intercept ./traffic ./evidence ./db ./agent ./server`（独立干净工作树，同步修正 `evidence/store_test.go` 适配 `CHG-036` 过滤无效 `asset_id` 与 `server/egress_probe_settings_test.go` 并发原子计数）：**`已通过测试`**（7/7 包全绿，0 failures，0 data races：`llmpool` 7.3s / `intercept` 4.2s / `traffic` 8.2s / `evidence` 5.7s / `db` 20.4s / `agent` 18.3s / `server` 99.9s）
  - `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.27-chg038' ./cmd/artex` + 临时 PG 实机启动冒烟（`INV-012`）：**`已通过测试`**（`/`=200、`/system/logs/`=200、`/api/health`=200）
  - 远端实例热更（蓝旭 `18919` & `jkt-236` `18787`）：**`已通过测试`**（双机均已运行逐字节一致的 `design-v2.8.27-chg039-ua`，SHA-256 `9566d169807d657e6ede1d0423075faeefbdce3035185bf5a6f9ebad7be21584`，服务 `active`，`EMBEDUI` 完整）
- **回退方式**：`git revert <commit>`；若已热更远端实例可回切上一版本二进制备份。
