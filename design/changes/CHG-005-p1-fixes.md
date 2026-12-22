# CHG-005 `design-v2.6.2` 代码质量 P1 治理（续时原子化、统一并发限流与日志优雅排空）

- **日期**：2026-12-22
- **类型**：并发可靠性加固、跨运行时统一限流、停机数据完整性修复
- **基础版本**：`design-v2.6.1`（`d14b3ae`）
- **目标分支**：`fix/v2.6-hardening-and-cleanup` → `docs/design-git` / `eco-scanner/main`
- **关联不变量**：`INV-007`（LLM 流量与统一并发闸门）、`INV-013`（订阅广播同步与停机排空）

## 1. 背景与问题

在 `design-v2.6.1` 代码复核中识别出 3 项高优先级工程质量问题（P1）：

1. **P1-1 `deadlineExtensions` 状态泄漏与非原子计数**：`server/engine.go` 原使用 `sync.Map` 独立做 `Load` / `Store`，高并发调用 `ExtendTaskDeadline` 存在竞态超限风险；任务超时复活（`resetTimeoutRevival`）或任务删除清理时未重置/清理对应计数，导致复活任务无法续时且长跑内存缓慢泄漏；`server/engine_timeout.go` 顶部仍残留已删除 `docs/` 的过期注释。
2. **P1-2 Go Agent 与 Pi Worker 并发限流割裂**：`server/pi_llm_proxy.go` 仅对 Pi 子进程生效且默认硬编码 3 并发（同时忽略 Go 侧的 Planner/Dreamer/Compactor/Norma/Chat 请求），在固定并发配额网关（例如 6 并发 Coding Plan）下极易触发 429/1302 抖动，而高配额网关又被旧 3 槽上限卡死；此外 `s.piLLMGate` 惰性初始化缺少互斥锁保护。
3. **P1-3 `logSink` 停机异步日志丢尾且不可重绑**：`server/logsink.go` 原使用 `dbOnce sync.Once` 绑定数据库且无停机排空逻辑，`Server.Close()` 关闭 PG 时缓冲通道内尚未落库的尾部日志会被直接丢弃，且单进程测试或多实例重建无法安全重新绑定数据库。

## 2. 改动详情

### 2.1 P1-1：`deadlineExtensions` 互斥原子预占与全生命周期清理

- [server/engine.go](../../server/engine.go)：将 `deadlineExtensions sync.Map` 替换为 `deadlineExtMu sync.Mutex` + `deadlineExtCount map[string]int`；在任务结束/删除清理路径调用 `e.clearDeadlineExtensions(taskID)`。
- [server/engine_timeout.go](../../server/engine_timeout.go)：
  - 新增 `reserveDeadlineExtension` / `releaseDeadlineExtension` / `clearDeadlineExtensions`；
  - `ExtendTaskDeadline` 在调用 `extender()` 之前原子预占额度，若 `extender()` 返回错误则立即回滚计数；
  - `resetTimeoutRevival` 重置超时复活状态时同步调用 `clearDeadlineExtensions(taskID)`；
  - 修正过期 `docs/` 注释指向 `design/modules/scheduler.md`。
- 新增竞态单测：[server/scheduler_fixes_test.go](../../server/scheduler_fixes_test.go)（`TestDeadlineExtensionsResetOnRevivalRollbackAndConcurrency`）。

### 2.2 P1-2：跨 Go Agent 与 Pi Worker 的统一 Profile 级 `max_concurrency` 并发信号量

- **存储与 API 契约**：
  - [db/schema.sql](../../db/schema.sql)：`llm_profiles` 表新增 `max_concurrency INTEGER NOT NULL DEFAULT 0`（含幂等 `ALTER TABLE` 迁移及 `CHECK (max_concurrency >= 0)` 约束）；
  - [db/config.go](../../db/config.go)：`LLMProfile` 结构体、双列清单（`profileCols` / `profileColsKey`）、`scanProfile` 及 `SaveProfile`（含插入与留空密钥/更新密钥两条 `UPDATE` 分支，负数归零）全链路透传 `MaxConcurrency`；
  - [server/dto.go](../../server/dto.go)、[server/server.go](../../server/server.go)、[server/server_mgmt.go](../../server/server_mgmt.go)：`LLMProfileDTO` 与 `GET/POST /api/llm`、`GET/POST /api/llm/profiles` 透传 `max_concurrency`；保存 Profile 时立即调用 `s.requestLimiterForProfile(id).Configure(...)` 热生效并唤醒所有等待中的 Go Agent 或 Pi Worker（即使该 Profile 当前非全局激活项）。
- **统一信号量与流生命周期绑定**：
  - [agent/request_limiter.go](../../agent/request_limiter.go)：`RequestLimiter` 新增 `maxConcurrency` 与 `inFlight`，导出幂等 `Configure(perSecond, perMinute, maxConcurrency)` 与原子 `Acquire(ctx) (func(), error)`（同时校验并发上限与滚动 RPS/RPM 窗口；仅在 `maxConcurrency > 0` 时释放才广播唤醒，避免纯限频模式产生无效唤醒）；`rateLimitedTransport.RoundTrip` 通过 `releaseOnCloseBody` 持有槽位直至流式 `resp.Body.Close()`。
  - [agent/provider.go](../../agent/provider.go)：`agent.Config` 新增 `MaxConcurrency`，`newProvider` 调用 `limiter.Configure(c.RatePerSecond, c.RatePerMinute, c.MaxConcurrency)`。
- **Pi 本地代理接入与竞态修复**：
  - [server/pi_llm_proxy.go](../../server/pi_llm_proxy.go)：用 `s.cfgMu` 保护 `s.piLLMGate` 惰性初始化；新增 `WaitPacing(ctx, key)` 与 `piLLMProxy.acquireSlot` 并接入 `s.requestLimiterForProfile`。
  - 当 Profile 显式设置 `max_concurrency > 0` 时，Go 侧与 Pi 侧共享同一 `RequestLimiter` 信号量（覆盖旧版固定 3 槽闸门），同时保留 429 自适应冷却；仅配置 RPS/RPM 而未配置 `max_concurrency` 时，先获取旧 Pi 闸门再在真正发请求前消费速率窗口；均未配置时完全兼容旧默认 3 并发（`ARTEX_LLM_MAX_CONCURRENCY` 可调）。
- 新增竞态与持久化单测：
  - [agent/request_limiter_test.go](../../agent/request_limiter_test.go)（`TestRequestLimiterMaxConcurrencyAndDynamicReconfig`、`TestRequestLimiterTransportHoldsSlotUntilBodyClose`）；
  - [server/pi_llm_proxy_test.go](../../server/pi_llm_proxy_test.go)（`TestPiLLMProxySharesProfileMaxConcurrencyLimiter`）；
  - [db/config_max_tokens_test.go](../../db/config_max_tokens_test.go)（`TestProfileMaxConcurrencyRoundTrip`）。

### 2.3 P1-3：`logSink` 有界停机排空与可重绑 DB 生命周期

- [server/logsink.go](../../server/logsink.go)：
  - 抽象 `logDBSink` 接口，移除 `dbOnce sync.Once`，改由独立外层锁 `dbLifecycleMu` + 状态字段 `dbTarget`/`dbCancel`/`dbDone` 管理异步写协程生命周期（绝不阻塞 `Write`/`add` 的 `s.mu` 热路径）；
  - 收到取消信号后在 `logSinkDrainTimeout = 2s` 内排空已入队日志，并支持前次写协程退出或 `StopDB` 后安全重新绑定；
  - 将写库失败降级输出改为 `fmt.Fprintf(os.Stderr, ...)`，满足 `.golangci.yml` `errcheck(check-blank: true)` 规则。
- [server/server.go](../../server/server.go)：`logSink.SetDB(s.ctx, m.pg)` 绑定服务根 context，并在 `Server.Close()` 尾部（所有后台协程退出后、关闭 PG 连接池前）显式调用 `logSink.StopDB(s.m.pg)`。
- 新增单测：[server/logsink_test.go](../../server/logsink_test.go)（`TestLogSinkGracefulDrainAndRebind`）。

## 3. 验证结果（真实记录）

- **状态声明**：`已通过测试`（静态检查、全量 17 包 PG `-race` 竞态测试与双平台 `-tags embedui` 编译全绿；**线上/过夜长跑验证状态：`尚未验证`**）。
- **验证命令与真实输出**：
  1. `go vet ./...` → **PASS**（0 warnings）
  2. 新增非测试 Go 代码行 `_ =` 审查 → **PASS**（0 违规，满足 `.golangci.yml` `errcheck(check-blank: true)`）
  3. 全新临时 PostgreSQL 库 `bterx_v26_test` 下执行：
     `ARTEX_PG_DSN="postgres://bytedance@localhost:5432/bterx_v26_test?sslmode=disable" go test -p 1 -race -count=1 ./...`
     → **PASS（17/17 含测试包全绿，0 failures，0 data races，总耗时 2m47s）**：
     `agent` (14.2s), `cmd/artex` (1.8s), `config` (1.4s), `db` (19.0s), `evidence` (4.6s), `guard` (1.5s), `intercept` (3.2s), `intercept/jev` (1.7s), `llmhttp` (1.6s), `llmpool` (1.6s), `llmrec` (1.8s), `mcphttp` (1.6s), `notify` (2.1s), `selfupdate` (3.4s), `server` (83.3s), `sidequestion` (2.1s), `traffic` (8.2s)
  4. 双平台 `-tags embedui` 编译校验（`-X main.version=design-v2.6.2`）：macOS arm64 与 Linux amd64 均构建成功且 `-h` 退出正常（满足 `INV-012`）。

## 4. 回退方案

- 数据库迁移仅为 `llm_profiles` 表追加可默认 `0` 的 `max_concurrency` 列，完全向后兼容老版本二进制；如需回退代码至 `design-v2.6.1`：
  ```bash
  git checkout design-v2.6.1
  ```
