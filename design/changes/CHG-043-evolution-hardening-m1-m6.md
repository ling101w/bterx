# CHG-043：双机轨迹离线演化 6 项框架与决策边界加固（M1–M6）

- **日期**：2026-12-30
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：基于蓝旭服务器（`lanxu-cf` `bterx_tsecbench_bctf_r2`，225 任务 / 30,743 节点 / 891,753 活动）与 JKT（`jkt-236` `artex`，6 长跑 SRC 任务 / 8,415 节点 / 187,597 活动）双机黑板全量轨迹两遍深度剖析，落地 6 项高 ROI 框架与决策边界加固（M1–M6）。

---

## 一、6 项加固明细（M1–M6）

### 1. M1 · Compactor 满载历史摘要冻结（`agent/compaction.go`）
- **根因**：`Compactor.minor()` 在 `activeDigests >= 8` 时每 60s 触发 `major()`，而 `major()` 把全部冷节点经 `topoBFSOrder()` 重排分块，导致图根附近新增 1 个冷节点即可触发涟漪式全量移位作废（蓝旭 4 长任务作废比 `15.61x`，JKT 5 长任务 `7.19x`）。
- **修改**：新增 `partitionSealedDigests()`，将已满载（`>= MaxMembers` 或 `>= 75% MaxBytes`）、成员仍全部为冷节点且 `content_version` 未变化的活跃 Digest 冻结（`sealed`）；`major()` 仅对未满载碎片、脏摘要与新增冷节点重组；`minor()` 仅在未封口碎片/脏摘要达阈时才触发 `major()`，同时保持 `maintain()` 4 返回值兼容。

### 2. M2 · Reporter 同源重复快速通道 + 目录直达 + 默认步数封顶
- **根因**：JKT `#3 tolead`（44% 重复）与 `#5 pos`（42% 重复）重复组 Reporter 工具消耗达 5,514 次（超过独立洞 4,445 次），且未直传 `intent_id`/`run_dir`、默认 `max_turns=0` 引发 `find /` 全盘考古（峰值 143 次工具）。
- **修改**：
  - `agent/tools.go`：`report_finding` 返回 JSON 新增 `intent_id` 与 `run_dir`（`<taskDir>/i<intentID>`）；
  - `server/scheduler.go`：新增 `buildReporterFastTrackContext()`，自动注入 `【精准定位指引（免全局盘搜）】`；当命中 `FindingCaseID > 0` 或 `possible_same_origin_hint` 非空时追加 `【同源/重复快速通道】`（限 `≤6` 次工具）；
  - `server/orchestration.go` & `agent/promptcatalog.go`：更新 `ReporterDefaultPrompt` 与 `reporterToolCallMessage`（保留 `reporterToolCallMessageV5` 用于代码即真相平滑升级，`INV-012`）；
  - `server/conversations.go`：`AgentKey == "reporter"` 且未显式配置 `max_turns`（`<=0`）时默认封顶 `24` 轮（完整尊重 DB/UI 显式覆写）。

### 3. M3 · Planner 抗长跑失忆账本与去重 KPI 可见化
- **根因**：JKT `#6 idx` Planner 消耗 181.4M 净输入、`list_facts` 2,420 次（单轮峰值 48 次，`waybillcheck` 重复检索 62 次），原因是在跑态（`active == true`）未设宽泛查图上限，且 `graph_overview` 缺少按资产收口账本与去重根因计数。
- **修改**：
  - `db/finding_cases.go` & `server/task_llm.go` & `agent/planner.go` & `agent/tools.go`：新增 `DB.TaskFindingCaseSummary(taskID)` 经 `Planner.SetFindingCaseSummary` 投影至 `graph_overview.finding_case_summary`（暴露 `unique_root_causes`、`unique_by_severity`、`duplicate_excess`、`top_duplicate_cases`）；
  - `agent/tools.go`：新增 `buildSurfaceLedger()` 在 `graph_overview` 注入紧凑按资产账本 `surface_ledger`（`active` / `finding_hit` / `closed_negative` / `probed`），已收口主机 0 工具直读；顺手修复 `addOneIntentContext` 对 `challenger` 写入 `origin="challenger"`；
  - `agent/planner_memo.go`：滚动备忘上限由 `600` rune / `2400` byte 适度放宽至 `1000` rune / `4000` byte；
  - `agent/planner_policy.go`：在跑态新增单轮宽泛检索上限 `maxActiveBroadQueries = 12`（仅限 `list_facts`/`search_all_worker_traces`，`list_findings` 与 `node_detail` 保持不限）。

### 4. M4 · Challenger 视野补全、宿主机越界硬拦截与开单克制
- **根因**：双机 Challenger 直接命中率仅 1.8%–2.6%，且 14.9%–15.8% 被 Planner `kill_work` 击杀（快照看不到在跑前沿、墓碑、人工提示与备忘）；在死目标高压下（`#374`、`#376`）甚至发生扫描宿主 PG DB / 浏览器 Cookie / 转录文件的越界（Reward Hacking）。
- **修改**：
  - `agent/challenger.go` & `agent/graph_tools.go`：新增确定性 `isChallengerScopeEscape()`，在 `challenger_open_intent` 与 `challenge_fact` 入口硬拦截宿主机 DB/浏览器 Cookie/评测控制面/转录路径探测（对远端目标站 PostgreSQL/Cookie/localStorage 合法测试零误杀）；
  - `agent/challenger.go` & `server/challenger.go`：`challenger_snapshot` 补齐 `running_intents`（接通 `RunningTelemetry`）、`open_intents`、`recent_stopped_intents`、`finding_list`、`hints`、`surface_ledger` 与 `planner_memo`；
  - 开单克制：未执行 `supersede_fact` 淘汰毒 Fact 时至多新开 `1` 条意图且优先级降至 `6`；淘汰毒 Fact 后允许至多 `2` 条（`priority=8`）；`challenge_fact` 复核单优先级由 `9` 降至 `7`。

### 5. M5 · 升档代码防呆护栏与 Planner 启发式精炼
- **根因**：双机 `escalate_work` 命中率（7.7%–11.7%）显著低于 `steer_work`（18.1%–26.0%），存在原地同模型升档、同一意图反复升档与纯侦察误升档。
- **修改**：
  - `db/supervisor.go`：`EscalateIntentModel` 拒绝同 `profile_id` 原地升档，且单意图上限升档 `1` 次（仅从 `blocked` 恢复放行）；
  - `server/task_llm.go`：`SetEscalateWork` 拦截未锁定 Profile 的意图升档到与当前 `workerRuntime.activeProfileConfig()` 相同的 `(model, reasoning_effort)`；
  - `agent/planner.go`：`plannerDefaultTmpl` 增补 `surface_ledger`、`finding_case_summary`、慢速盲注优先抽 `<20` 行小表与范围外高价值衍生源站标 `PARKED` 提示（全文连同 `plannerCommanderInstruction` 保持在 `≤2,200` rune 红线内）。

### 6. M6 · 死目标自动暂停闸门与 Planner 误拒答单次澄清守卫
- **根因**：靶标容器宕机后任务在持续 502/404 上空转 20+ 小时（`#374` 33 条、`#376` 29 条连空）；部分长跑 SRC 任务出现 Planner 误把授权测试判成未授权并 `kill_work`。
- **修改**：
  - `server/target_liveness.go`、`agent/cancelcause.go`、`server/engine.go`：新增 `evaluateDeadTargetStreak` / `maybePauseOnDeadTarget`，仅当连续 `>=4` 条零发现结案意图跨越 `>=30m` 全部为纯目标基础设施不可达信号、无出口代理故障信号、无健康 HTTP 200 响应且无在跑推进 Worker 时，才自动以 `paused_by_target_unreachable` 暂停任务并阻断后续 Challenger；
  - `agent/planner_policy.go` & `agent/planner.go`：接入 `RefusalAuditGuard`——`kill_work` 理由命中拒答话术时首次拦截并返回授权澄清提示；Provider 报拒答 `stop_reason` 时单次注入澄清重试。

---

## 二、测试与真实验证记录

| 检查项 | 命令 / 范围 | 真实结果 | 验证状态 |
|---|---|---|---|
| 双平台静态检查 | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...` | 0 错误、0 警告 | `已通过测试` |
| 临时 PG 全量 `-race` 回归 | `ARTEX_PG_DSN=... go test -p 1 -race -count=1 ./db ./agent ./server` | `db` 26.1s、`agent` 14.9s、`server` 100.3s 全部 PASS，0 race | `已通过测试` |
| `INV-012` 双平台 `-tags embedui` 与 HTTP 200 冒烟 | `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.30-chg043' ./cmd/artex`（macOS + Linux amd64）+ 临时 PG 实机启动 | `GET / => HTTP 200`、`GET /api/health => HTTP 200` | `已通过测试` |
| 远端生产实例热更与新版本长跑 A/B 实测 | 尚未热更至 `lanxu-cf` / `jkt-236` | 待负责人确认时机部署并做新旧版本 A/B 回归 | `尚未验证` |

---

## 三、不变量核查与回退方式

- `INV-001`（Planner 零执行）：`surface_ledger`、`finding_case_summary` 与 `RefusalAuditGuard` 均不赋予 Planner 任何执行命令能力。
- `INV-003`（暂停/取消传播）：`paused_by_target_unreachable` 接入 `taskExecutionPaused` 与 `AbortPausedByTargetUnreachable`，即时阻断派单与后台 Challenger。
- `INV-007`（密钥隔离）：`TaskFindingCaseSummary` / `surface_ledger` 严禁读取或回显凭据/密钥字段。
- `INV-012`（嵌入式 UI + 代码即真相）：已验证 `-tags embedui` 编译与 `/` HTTP `200`；`plannerDefaultTmpl` / `ReporterDefaultPrompt` / `reporterToolCallMessageV5` 走自动幂等升级且完整保留用户 UI 定制。
- **回退方式**：无任何数据库 Schema 迁移，`git revert <commit>` 即可安全恢复至 `CHG-042`。
