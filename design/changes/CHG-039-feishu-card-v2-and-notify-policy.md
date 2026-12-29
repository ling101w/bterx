# CHG-039：飞书 Card JSON 2.0 推送卡片升级与暂停静音 / 不重推 / 高信噪比运维告警收口

- **日期**：2026-12-29
- **基线提交**：`d5100ae`（`CHG-038`）
- **实机部署版本**：`design-v2.8.27-chg039`（`jkt-236` `127.0.0.1:18787`）
- **验证状态**：`已通过测试`（`notify`/`db`/`server` 竞态单测全绿 + 跨平台 `go vet` + `-tags embedui` 编译 + `jkt-236` 实机热更核验）

## 1. 用户原始需求

1. 升级飞书推送卡片视觉呈现（Card JSON 2.0），私聊预览确认版式后直接固化（“不用调整细节 把逻辑改了就行”）。
2. 明确通知推送核心策略：
   - **暂停了的任务不再推送**（“暂停了的就不要再推送了”）；
   - **之前推送过一次的漏洞后面不再重复推送**（“上面之前推送过一次的 后面也不要推送了”）；
   - **运维告警不再推送「转到人工审批」**，改为仅在真正严重的运维故障（如模型额度耗尽/持续限流无备用、代理彻底不可用等）时推送（“推送的运维日志里面，能不能不要推送‘转到人工审批’的，推送别的，比如说限流了，或者代理超时了这些”）；
   - **严控噪音，能自愈的小问题绝不推送**（“改改推送逻辑 没大问题就别推送啊 一个简单的代理切换也推送干嘛”）。
3. 保持 `jkt-236` 既有漏洞推送渠道（`zhixu 推送`：`mode=digest`、`notify_digest_interval_min=1440`、`min_severity=medium`）与 `chg036b` 拦截配置不变。

## 2. 修改前后机制对比

| 维度 | 修改前 | 修改后 |
|---|---|---|
| 飞书推送卡片格式 | Card 1.0 扁平 Markdown 列表，缺危级概览、任务分组与中低危折叠 | **Card JSON 2.0（`schema: "2.0"`）**：汇总卡片含最高危级 Header + 胶囊徽标 + 4 列 KPI + 按任务分组 + 超限/中低危 `collapsible_panel` 折叠；单条与运维卡片采用双列元数据网格；对不可信字段转义 `<`/`>` 防标签注入，严格保持 `kept` 前缀不变量 |
| 已暂停任务推送 | `FanOutPendingEvents` 与领取/汇总查询未检查任务暂停状态，暂停中任务的新旧漏洞仍会入队或到期推送 | **三层静音**：① `FanOutPendingEvents` 跳过 `paused OR status='paused' OR deleted_at IS NOT NULL` 任务的漏洞类事件（仍标 `fanned_out=true` 防空转）；② 新增 `SkipPausedTaskDeliveries` 在 `step` / `stepRealtime` / `stepDigest` 自动将暂停任务存量 `pending`（及租约过期 `sending`）漏洞投递标为 `skipped`（`任务已暂停，跳过推送`），避免拉红积压告警；③ `ClaimRealtimeDeliveries` / `DigestBatchDue` / `ClaimDigestBatch` SQL 兜底排除暂停任务漏洞。重大运维故障告警（如 `coordinator_paused`、`proxy_exhausted`）刻意豁免 |
| 重复漏洞推送防护 | 仅靠事件行 `fanned_out` 标记，缺少按 `(channel_id, finding_id)` 的投递幂等护栏 | `FanOutPendingEvents` 对 `finding_created` 额外查重同渠道已存在的 `pending`/`sending`/`sent` 投递（含同批次去重）；配合 `RetryNotificationDelivery` 禁止重发 `sent` 行，确保已推送漏洞永不二次入队 |
| 运维告警默认范围 | 开启 `on_operational_events` 即推全部事件（含高频 `approval_pending`）；初版对代理单节点冷却与自动切换也推送导致刷屏 | 新增 `IsDefaultOperationalEvent` 默认排除 `approval_pending`（仅 `filter.event_kinds` 显式列出时放行）；新增 `EventLLMRateLimited`（`🚦 模型限流 / 额度熔断`）并保留 `EventProxyDegraded` 历史类型兼容渲染，但**彻底移除所有自愈类推送** |
| 高信噪比触发门槛与防刷屏 | 节点冷却、代理自动切换、短时自愈限流也会打扰运维群；多任务同时代理耗尽会连发 N 条 | 统一走 `Server.EnqueueOperationalNotifyWithCooldown`（**30 分钟冷却**）：<br>• **出口代理**：单节点进入冷却、代理池自动切换至健康节点、短时断线自动重连恢复 **一律静默（0 推送）**；**仅当全部重连耗尽、任务彻底卡停等待人工排查**时发 `EventProxyExhausted`（全局 `dedupKey="proxy_exhausted"`，多任务同停只推 1 条）；<br>• **LLM 模型**：未熔断瞬时 429、有健康备用可无缝接管的瞬时熔断、首次 `<5m` 短冷却自愈熔断 **一律静默（0 推送）**；**仅当硬额度耗尽（`1310`/402）/鉴权失效（401/403）或无健康备用时的持续熔断（`Trips>=2` 或冷却 `>=5m`）**才按 Profile 冷却 30 分钟推送 `EventLLMRateLimited` |

## 3. 涉及文件与不变量核查

- **核心修改（14 个 Go 文件）**：
  - `notify/`: `notify.go`, `event.go`, `filter.go`, `feishu.go`, `filter_test.go`, `channels_test.go`
  - `db/`: `notification.go`, `notification_delivery.go`, `notification_test.go`
  - `server/`: `server.go`, `llmpool.go`, `notifier.go`, `proxy_autoresume.go`, `notify_api_test.go`
- **设计文档**：`design/ARCHITECTURE.md`, `design/modules/scheduler.md`, `design/STATE.md`, `design/changes/CHG-039-feishu-card-v2-and-notify-policy.md`
- **不变量核查**：
  - `INV-007`（密钥隔离）：LLM/代理告警摘要统一经 `maskSecrets` 与 UTF-8 rune 截断，不泄露 API Key 或代理凭据。
  - `INV-009`（漏洞写入零阻塞）：`RecordNotificationEventTx` 盲插 + SAVEPOINT 事务隔离保持不变，暂停静音与去重全部在事务外执行。
  - `INV-012`（`-tags embedui`）：使用 `GOOS=linux GOARCH=amd64 go build -trimpath -tags embedui` 编译部署并验证二进制内嵌 `_next/static` 静态资源完整。
  - `INV-013`（停机排空与上下文取消）：`notifyLLMHealthState` 与 `EnqueueOperationalNotifyWithCooldown` 均尊重 `ctx.Err()`，关停时不再写入数据库。

## 4. 真实测试命令与验证结果

在 `d5100ae` 之上使用全新临时 PostgreSQL 库 `artex_test_chg039` 执行：

1. `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...` → **PASS（0 警告）**
2. `go test -race -count=1 ./notify/...` → **PASS（2.810s）**
3. `ARTEX_PG_DSN=... go test -race -count=1 ./db/... -run 'TestNotification|TestRecordNotification|TestFanOut|TestClaim|TestDigest|TestDelivery|TestListNotification|TestSetFindingStatus|TestSaveNotification|TestDeleteChannel|TestFinishFindingRetest|TestSkipPaused'` → **PASS（10.022s）**
4. `ARTEX_PG_DSN=... go test -race -count=1 ./server/... -run 'TestNotify|TestOperationalNotify|TestDigestTick|TestProxy'` → **PASS（14.859s，显式断言未熔断 429 与首次 1m 短冷却熔断静默、持续熔断/1310 额度耗尽/代理耗尽 30m 去重推送、暂停任务漏洞静音）**
5. `GOOS=linux GOARCH=amd64 go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.27-chg039' ./cmd/artex` → **PASS（64 MB）**
6. **`jkt-236` 实机部署验证**：
   - 备份至 `/data/bterx/artex.bak-pre-chg039`，SHA-256 校验一致（`6be8b2bcea7bc0e9606efba3be5bac44c5318cc00bdc17e97f91a0ca2ae79eaf`）后原子切换并重启 `artex.service`（`active`，`EMBEDUI_VERIFIED=OK`）。
   - 重启后等待超过 1 个通知轮询周期（5s）：渠道 #1（`118 sent / 123 skipped`）与渠道 #2（`6 sent`）零新增误推。

## 5. 回退方案

- **服务端二进制回退**：`ssh jkt-236 "sudo cp -a /data/bterx/artex.bak-pre-chg039 /data/bterx/artex && sudo systemctl restart artex.service"`
- **渠道 #2 开关回退**：`UPDATE notification_channels SET filter = filter - 'on_operational_events' WHERE id = 2;`
- **代码回退**：`git revert <chg039-commit>`（无任何数据库表结构变更，零迁移回滚成本）。
