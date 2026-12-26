# CHG-026: 移除 CVSS 评分与强签名去重、全链路 UTF-8 截断/PG 日志清洗修复及 Go LLM 401/403 故障转移对齐

- **日期**：2026-12-26
- **分支**：`feat/v2.8-muteki-src-absorption`

## 1. 用户原始需求与触发背景

> 负责人针对 Task `#169` 第 4 项及主动巡检发现的 2 项高优隐患拍板：
> 1. **“CVSS 评分去了吧，直接不要了。那个强签名，去重的话也没什么用。我们现在重复的报告，它不是会收在一个框里吗？”**
>    - 核验确认：前端漏洞折叠归组由 **`finding_cases`（漏洞文件夹）+ `finding_case_suggestions` + `agent/finding_dedup_hint.go`** 独立驱动，与 CVSS 和 `strong_signature` 100% 解耦，移除后不影响重复报告折叠。
> 2. **“你上面说的高优的那两个修了吧”**：
>    - **高优 #1**：全链路同类 UTF-8 按字节截断隐患（`server/proxy_autoresume.go`、`agent/http_send.go`、`agent/recon_tools.go`、`agent/js_extract.go`）及 `db/logs.go` (`InsertLog`) 缺少 NUL / 非法 UTF-8 清洗；
>    - **高优 #2**：Go 侧 `server/task_llm.go`（Planner / Compactor / Reporter）遇上游 `401/403`（如无效 Key 或账号风控 `code 11140`）未与 `server/pi_llm_proxy.go` 对齐，不自动推进备用配置链。
> 3. **竞态测试顺带修复（`INV-013`）**：全量 `-race` 回归中暴露 2 项历史并发问题（`server/inheritance_api_test.go:89` 未经 `lifecycleSnapshot()` 读取 `SourceTaskIDs`；`Server.Close()` 未等待 `runAndPump` 异步触发器会话协程排空即关闭 DB），一并根治。

## 2. 改造前与改造后

| 编号 | 模块 | 改造前 | 改造后 |
|---|---|---|---|
| **Item 1** | 移除 CVSS 3.1 评分与 `strong_signature` 强签名去重 | 保留 `evidence/cvss*.go`、`cvss_evaluate` 工具、`POST /api/findings/{id}/cvss`、`db.UpdateFindingCVSS` / `ComputeStrongFindingSignature` / `FindStrongSignatureCollisions`、`findings` 查询与 DTO 中 `cvss_vector`/`cvss_score`/`cwe_id`、Reporter 强制 `cvss_evaluate` 流程及前端漏洞详情页 CVSS 3.1 徽章与内联打分表单；且 `cvss_evaluate` 实际存在按分数覆盖真实危级的漂移问题，`strong_signature` 未接入折叠流形同虚设 | 全链路彻底删除 `evidence/cvss.go`、`evidence/cvss_test.go`、`cvss_evaluate` 工具与 `reports-retest` 子域（`PruneRetiredSystemTools` 启动自动清理旧系统工具行）、`POST /api/findings/{id}/cvss`、强签名去重函数（仅保留覆盖率模板规范化 `NormalizeRouteSignature`）、DTO/SQL 字段读写及前端详情页 CVSS UI；升级 `ReporterDefaultPrompt`、`reporterToolCallMessage`（归档旧版为 `V4` 供 `upgradeReporterTriggerMessage` 自动热升级）与 `manualFindingReportMessage`；遵循 `CHG-018` 兼容惯例不执行破坏性 `DROP COLUMN`；`finding_cases` / `finding_case_suggestions` / `finding_dedup_hint.go` 100% 保持不变 |
| **Item 2** | 全链路 UTF-8 截断与 PG 日志清洗（高优 #1） | `truncateProxyError` (`s[:240]`)、`http_send` (`lastRespBytes[:2048]`)、`extractCompactHeadersAndCookies` (`v[:200]`)、`maskSecretPreview` (`s[:120]` / `s[:6]…s[len-4:]`) 均按字节切片，切在中文/多字节 UTF-8 中间会产出非法序列；`db.InsertLog` 直接入库未清理 `\x00`/非法 UTF-8 | 4 处截断全部改为 UTF-8 rune 边界截断（`http_send` 使用 `truncateUTF8Bytes` + `sanitizeUTF8Text` 按字节上限对齐 rune 起点并清洗 `\x00`/非法字节；其余 3 处按 `[]rune` 截断）；`db/logs.go` 新增 `sanitizePGText` 在 `InsertLog` 写 PG 前统一清洗 `\x00` 与非法 UTF-8 字节 |
| **Item 3** | Go 侧 LLM `401/403` 故障转移对齐（高优 #2） | `server/task_llm.go` 的 `completeTaskLLM`/`streamTaskLLM` 仅在 `isQuotaExhaustedError` 为真时推进任务配置链，上游返回 `401/403`（如 WorkBuddy `code 11140` 账号受限）直接报错不切备；`fastFallbackProvider`（供 `Compactor` 使用）在全局 fast 配置 `401/403` 或额度耗尽时不回退到任务主链路 | 保留 `isQuotaExhaustedError` 严格语义不动；新增 `isUpstreamAuthOrRestrictedError`（覆盖 `status 401/403`、`code 11140`、`account has been restricted`/`账号存在异常行为`、`invalid api key`/`authentication_error`/`permission_error`）与 `shouldAdvanceTaskFailoverChain`；`completeTaskLLM`、`streamTaskLLM`、`isRetryableStreamError` 统一接入实现 0 同源重试并立即切备；`emitTaskLLMTransition` 区分「鉴权失败或账号受限」与「额度不足」审计文案；`fastFallbackProvider` 在 `Complete` 与流式提交前遇不可用错误时自动降级到任务主链路 `fallback` |
| **Bonus** | 停机协程排空与测试并发安全（`INV-013`） | `Server.Close()` 未等待 `conversations.go` 的 `go s.runAndPump(...)` 异步触发器会话协程退出，停机/测试清理阶段可能继续查已关 DB 或写工作目录；`inheritance_api_test.go:89` 无锁直读 `currentAfter.SourceTaskIDs` | 为 `Server` 增加 `triggerClosed`（由 `queueMu` 守卫）与 `triggerWG`，在 `Server.Close()` 取消根 `ctx` 后置位并 `triggerWG.Wait()`；修复 `inheritance_api_test.go:89` 改用 `lifecycleSnapshot().SourceTaskIDs` |

## 3. 影响范围与不变量核查

- **影响模块**：`evidence/`（删 2 文件）、`agent/`（`src_tools.go`、`tool_disclosure.go`、`recon_tools.go`、`promptcatalog.go`、`http_send.go`、`js_extract.go`、`utf8_truncation_test.go`）、`db/`（`findings.go`、`src_modules.go`、`schema.sql`、`logs.go`、`logs_test.go`）、`server/`（`orchestration.go`、`finding_report.go`、`src_workbench_api.go`、`dto.go`、`proxy_autoresume.go`、`task_llm.go`、`server.go`、`conversations.go` 及对应测试）、`web/src/`（`function/findings/detail/page.tsx`、`src-workbench-api.ts`、`types.ts`）与 `server/webui/dist/`。
- **不变量核查**：`INV-001` ~ `INV-014` 全部满足；
  - `INV-009`（漏洞优先入库与折叠独立）：`finding_cases`、`finding_case_suggestions`、`finding_dedup_hint.go`、`evidence/verifier.go` 与 `evidence/race_probe.go` 零受影响；
  - `INV-012`（嵌入 WebUI 与代码即真相）：已重建并同步 `server/webui/dist/`，`-tags embedui` 编译冒烟验证 `/`、`/function/findings/detail/` 均返回 HTTP `200`，且 `tools` 表中 `cvss_evaluate` 记录数为 `0`；`ReporterDefaultPrompt` 与 `reporterToolCallMessage`（含 `V4` 升级分支）由启动期代码即真相自动同步，保留人工定制覆盖；
  - `INV-013`（停机排空）：新增 `triggerWG` 补齐触发器会话协程排空，消除了关闭 DB 后异步 `reporter` 协程残留的隐患。
- **回退方案**：本次改动对历史 PG 表结构零破坏（未删旧列），可通过 `git revert <commit>` 一键无损回退。

## 4. 验证记录

| 检查项 | 命令与真实结果 | 状态 |
|---|---|---|
| 残留静态扫描 | 全仓正则检索 `cvss|strong_signature|reports-retest|cwe_id`：代码层仅剩回归防复活断言与 `reporterToolCallMessageV3/V4` 升级常量，其余 0 残留 | `已通过测试` |
| WebUI 类型检查与静态构建 | `cd web && npx tsc --noEmit && npm run build:static && rsync -a --delete out/ ../server/webui/dist/`：0 TS 错误，34/34 静态页编译并同步完成 | `已通过测试` |
| 跨平台 Go 静态检查 | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：0 错误 0 警告 | `已通过测试` |
| 全仓临时 PG `-race` 并发测试 | 20 个核心包（独立洁净临时 PG 库 `bterx_test_chg026_core_*`）18/18 有测试包全绿（`agent` 17.6s、`db` 20.4s、`evidence` 5.0s、`intercept` 3.4s、`traffic` 8.6s、`vault` 2.8s 等）+ `./server`（独立洁净临时 PG 库 `bterx_test_chg026_srv4_*`）`ok zhixu/server 72.705s`；0 失败、0 数据竞态 | `已通过测试` |
| 嵌入式单二进制编译与实机冒烟（`INV-012`） | `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.17' ./cmd/artex` + 临时 PG 启动实测：`GET /` HTTP `200`、`GET /function/findings/detail/` HTTP `200`、`GET /api/health` HTTP `200`、`SELECT count(*) FROM tools WHERE key='cvss_evaluate'` = `0` | `已通过测试` |
| 蓝旭/远端实机热更长跑验证 | 本地提交已就绪，尚未推送并热更至正在运行 Task `#169/#170` 的远端机器 | `尚未验证` |
