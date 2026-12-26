# CHG-025: Task #169 长跑复盘 5 项运行时与审批快照 Bug 修复

- **日期**：2026-12-26
- **分支**：`feat/v2.8-muteki-src-absorption`

## 1. 用户原始需求与触发背景

> 蓝旭服务器 Task `#169`（`openai`，连续长跑 11+ 小时、175 个 intent、9,353 次 LLM 调用、7,021 次工具审批）复盘排查出 6 个运行期代码/设计问题，负责人确认先修复 **1、2、3、5、6** 五项（并单独评估第 4 项重洞去重/评分漂移方案，以及排查其余潜在问题）：
> 1. `[vault] auto-bridge material#330 upsert failed: ERROR: invalid byte sequence for encoding "UTF8": 0xef (SQLSTATE 22021)`；
> 2. Worker 9 次调用 `list_asset_notes` 报 `Tool list_asset_notes not found`；
> 3. 审批流脚本捕获器不识别“同 Bash 内联 Python 先写/改脚本再执行”，导致 Task `#169` 唯一一次超时拦截（`intercept_pending #18235`，卡死 Worker 5 分钟）；
> 5. 在跑任务（Task `#169` / `#170`）数据库 `tasks.status` 长期停留在 `created`，且 `deriveTaskStatus` 与 `resolvedTaskStatus` 存在口径差异；
> 6. `server_logs` 将正常任务创建/规划日志误标为 `error`/`warn`，以及 `artifact_id` 截短前缀报错引导不够明确。

## 2. 改造前与改造后

| 编号 | 模块 | 改造前 | 改造后 |
|---|---|---|---|
| **Fix 1** | Vault 凭据自动桥接 (`server/src_workbench_api.go`) | `label = label[:80]` 按字节切片中文摘要，第 80 字节切在 3 字节汉字/标点（如 `，` `0xef 0xbc 0x8c`）中间，触发 PostgreSQL `SQLSTATE 22021` 写入失败并静默丢失凭据 | 新增 `sanitizePGUTF8` 与 `truncateUTF8Runes(summary, 80)`：先清洗 NUL 字节与非法 UTF-8 字节，再按 Unicode rune 边界截断至 80 字，并同步净化 `HeaderDomain` |
| **Fix 2** | 渐进式工具披露对齐 (`agent/tool_disclosure.go`) | `list_asset_notes` 被折叠进二级子域 `memory-intel`，但 `worker.go`/`intelligence.go`/`commander.go` 提示词均指引 Worker 直接调用顶层 `list_asset_notes`，导致实跑 9 次 `Tool not found` | 将 `list_asset_notes` 从 `SubdomainForTool` 移出，与 `kb_query`/`list_materials` 一致作为常驻核心只读工具直接暴露（约 150 字符轻量 Schema），保留 `project_memory_read`/`project_memory_save`/`record_asset_note` 在 `memory-intel` |
| **Fix 3** | 审批零执行 Python 脚本写入/修补快照 (`intercept/static_python_write.go`, `intercept/scripts.go`) | 仅静态捕获 `cat > file <<'EOF'` 与静态 `sed` 写入；Worker 用 `python3 - <<'PY'` 读取已有脚本做字面 `.replace()` 生成新脚本并紧接着执行时，捕获器因磁盘文件尚不存在报 `ENOENT`（`incomplete`），触发误 `ASK` 并阻塞 5 分钟 | 新增纯 Go **零执行**静态 Python 子集分析器 `static_python_write.go`（严格白名单：字面字符串、`open`/`Path` 读写、`with open`、`.replace()`、字面 `+`、纯 `print`、`import pathlib`；严禁 f-string/控制流/未知导入/子进程，且先检查 `python*` 未被 shell 函数或 `PATH=` 遮蔽），无副作用还原最终源码并产出完整 `ReviewScript`；遇动态逻辑则 **fail-closed** 并将目标路径标记为不透明，防止后续执行误读磁盘陈旧文件 |
| **Fix 5** | 任务运行态 DB 落库与状态口径对齐 (`db/tasks.go`, `server/manager.go`, `server/orchestration.go`) | `StartTaskRunSegment` 只写 `run_segment_started_at` 不推进 `status`，新任务全程停在 `created`；`Manager.StartTaskRunSegment` 遇已设 `run_segment_started_at` 直接早退；`deriveTaskStatus` 漏判 `queued` 与 `chain_exhausted` | `db.DB.StartTaskRunSegment` 在同一原子 `UPDATE` 内将 `status='created'` 推进为 `'running'`；`Manager.StartTaskRunSegment` 仅在 `RunSegmentStartedAt > 0 && Status == "running"` 时走快路径并同步镜像内存状态（重启自动自愈旧任务）；`deriveTaskStatus` 直接复用 `resolvedTaskStatus` |
| **Fix 6** | 后端日志分级清洗与产物 ID 报错引导 (`server/logsink.go`, `agent/artifact_registry.go`) | `levelOf` 对全文做粗子串匹配，用户任务描述中 URL（如 `dontpanic.api.openai.com`）、`[planner-decision]` 目标分析正文（含“不可达”）和 `quiet gate: ... skipping` 被误标为 `error`/`warn`；`VerifyIDs` 仅展示最近 5 个产物且未点明后缀截断错误 | `levelOf(tag, msg)` 直接豁免 `[planner-decision]` 与 `quiet gate: active work healthy`，扫描前剥离 `«...»` 用户描述与 URL，并对英文关键词启用 ASCII 词边界匹配；`ArtifactRegistry.VerifyIDs` 保持随机 Nonce 防编造红线不变，扩大最近产物提示至 8 条并在命中 `art-\d+` 截断前缀时明确提醒补全 8 位十六进制后缀 |

## 3. 影响范围与不变量核查

- **不变量核查**：`INV-001` ~ `INV-014` 全部满足；
  - `INV-003`（终态不可覆盖）：`StartTaskRunSegment` 严格限定 `WHERE status IN ('created','running') AND NOT paused AND NOT queued`，绝不触碰 `done`/`failed`/`timeout`；
  - `INV-006`（全工具护栏与零执行安全审计）：`static_python_write.go` 零子进程、有界操作步数与字节上限、动态写法 fail-closed 并阻断陈旧磁盘读；
  - `INV-008`（按需查证）：`list_asset_notes` 仍为按需调用工具，绝不自动注入正文；
  - `INV-012`（嵌入 WebUI 构建）：已通过 `-tags embedui` 编译与实机 `/` HTTP 200 冒烟验证；未变更 DB Schema（仍 69 表）、内置 Prompt 或默认工具绑定表，无需新增迁移。
- **兼容性与回退**：保留 `db.DB.StartTaskRunSegment` 原有函数签名；整次改动可通过 `git revert <commit>` 无损回退。

## 4. 验证记录

| 检查项 | 命令与真实结果 | 状态 |
|---|---|---|
| 跨平台静态检查 | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`（0 错误 0 告警） | `已通过测试` |
| 全量临时 PG 竞态回归测试 | `createdb bterx_test_srv_chg025 && ARTEX_PG_DSN=... go test -p 1 -race -count=1 ./db ./intercept/... ./agent ./server`：`db` (22.35s)、`intercept` (3.33s)、`intercept/jev` (1.47s)、`agent` (17.83s)、`server` (87.76s) 全部通过，0 失败 0 数据竞态 | `已通过测试` |
| 新增定向回归单测 | `TestTruncateUTF8RunesPreservesValidUTF8ForPG`、`TestSubdomainForToolHasNoGhostNames`（`list_asset_notes` 常驻断言）、`TestStaticPythonInlineWriteAndPatchCapture`（含 `#18235` 真实场景与 5 组 fail-closed 安全测试）、`TestTaskRunSegmentLifecycle`（`created->running` 断言）、`TestParseLogLevelClassification`（8 组真实日志行分级断言） | `已通过测试` |
| 嵌入式单二进制编译与 `/` 冒烟（`INV-012`） | `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.16' ./cmd/artex` + 临时 PG 实机启动验证 `GET /` HTTP `200`、`GET /api/health` `{"ok":true}` HTTP `200` | `已通过测试` |
