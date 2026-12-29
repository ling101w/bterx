# CHG-042：Planner 档位预算与四处同改先判因升档、探针 5 步脉搏及 Challenger 写库超时/预取/滑窗兜底加固

- **日期**：2026-12-29
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：基于离线演化评审（双机 PG 黑板全量轨迹诊断）与复核拍板（「改吧」），集中落地 4 项经过代码与数据交叉核实的高收益框架优化（P0-2、P0-3、P1-4、P1-5）。

---

## 一、问题诊断与修改内容

### 1. P0-2：消除意图微切片饥饿与 `quick` 10 分钟墙钟陷阱
- **问题**：`jkt-236` Task `#2` 274 条意图中 244 条（89%）被标为 `budget_tier="quick"`（墙钟仅 10m / 600s），叠加旧文案催促显式手填 `tool_budget (30~600)`，导致大量探索意图未跑完步数即撞 10 分钟墙钟收尾拦截。
- **修改**：
  - `agent/planner.go`（`plannerDefaultTmpl`）与 `agent/tools.go`（`add_intent` Schema 及 `budget_tier`/`tool_budget` 描述）：改为**默认按 `budget_tier` 分配**（`quick=10m/80步` 仅用于纯探活或单点复核；常规探索与利用默认 `standard=20m/180步` 或省略；复杂深挖用 `deep=40m/300步`；终局 `endgame=60m/400步`），仅确需覆盖档位时才显式传 `tool_budget`。

### 2. P0-3：四处同步收口“先判因再升档/止损”与方向级 `PARKED` 止损
- **问题**：`CHG-036` 已通过 `SetProfileValidator` 熔断拦截修复跨池升档变 `blocked`，但 `agent/planner.go` 内仍有 **4 处**（`probe_alert`、`progress_checkin`、`escalation_ladder`、`plannerDefaultTmpl`）一致催促“优先调 `escalate_work`”，导致环境/代理阻塞或跑偏时误升强模型，且同假说多次正常 `done` 无新原语时缺少方向级止损。
- **修改**：
  - `agent/planner.go` 4 处文案同步统一为：**先判因再动作**——环境/代理/缺前置或明显跑偏直接 `kill_work` 止损（**禁升档**）；仅当高价值资产已握有明确正向原语且卡在复杂推理/利用链时才调 `escalate_work`（优先同家族切 `max` 档，其次强模型）；
  - 补齐**方向级止损**：同一假说连续 2~3 条意图（即使正常 `done`）未产出新原语，立即在 `<planner_memo>` 标 `PARKED` 转向正交攻击面；
  - 同步精炼 `plannerDefaultTmpl` 全文，严格守住 `plannerDefaultTmpl + plannerDispatchInstruction + plannerCommanderInstruction ≤ 2,200` runes 红线。

### 3. P1-4：零 DB 开销 `recent_steps` 5 步动作脉搏 + 收紧 trace 催翻话术 + Worker 精简交接指针
- **问题**：Planner 虽因单轮短会话结构无法达到 Worker 级 95% 缓存率，但每轮额外多出 2~5 轮 `get_worker_trace` 往返显著拉高上下文膨胀与规划超时；Worker 跨棒也存在高频翻前任 trace（1,409 次）。
- **修改**：
  - `server/supervisor_probe.go`、`agent/commander.go`、`agent/tools.go`：在零 DB 内存探针 `intentTelemetry` 新增 5 长度环形切片 `recentSteps`（每条单行 `≤ 60` runes，调用出错自动追标 `[ERR]`，快照深拷贝防竞态），经 `IntentTelemetrySnapshot` → `agent.IntentTelemetryInfo` 透出至 `graph_overview.running_intents[].recent_steps`；
  - `agent/planner.go`（4 处触发与提示词）与 `agent/tools.go`（`kill_work` 描述，顺手清除残留 `get_worker_output` 文案）：统一引导优先读 `running_intents.recent_steps` 与 `last_progress_note`，仅连错/空转或拟 `kill_work`/`escalate_work` 前再调 `get_worker_trace`；
  - `agent/worker.go`（`workerDefaultTmpl`）：在 `record_fact` 指导中要求阶段收尾/换棒时于 `detail` 写清 **1 行关键指针（已验端点 + 关键参数 + 状态码 + 留存脚本相对路径）**，勿塞大段原始输出，便于后任直接 `read` 脚本复用而不污染探索图体积。

### 4. P1-5：修复 Challenger 临界写库超时 Bug、预取一手输出与配额提示、补零漏洞滑窗兜底唤醒
- **问题**：
  1. `agent/challenger.go` `challengerWriteContext` 原逻辑在 `toolCtx.Err() == nil` 时原样返回快过期的 `toolCtx`，在进入 `challenger_open_intent`/`challenge_fact` 仅剩不足 1s 时落库半路爆 `context deadline exceeded`（`CHG-033` 后仍复现 10 次）；
  2. Challenger 仍频繁撞 6 次只读上限（尤其翻 `query_graph_history`），看不到已用余量；
  3. 常规正向 `confirmed` 事实命中突破关键词会不断清零 `barren_streak`，导致 `jkt` Task `#2` 长期零新漏洞却 0 次唤醒 Challenger。
- **修改**：
  - `agent/challenger.go`：
    - 修复 `challengerWriteContext`：**始终**基于 `context.WithoutCancel(toolCtx)` 派生独立 `10s`（`challengerWriteCommitGrace`）PG 提交超时，并通过 `context.AfterFunc(parentCtx, cancel)` 实时联动父任务取消（严守 `INV-003` 且无泄露）；
    - 新增 `prefetchChallengerEvidence`：启动时自动预取最近至多 2 条停滞意图的精简一手证据（每条 `≤ 2,400` 字节）注入 `challenger_snapshot.prefetched_evidence`（仍保留 `supersede_fact` 须显式 `peek_intent_evidence` 的强核验门禁）；
    - 每次只读工具返回末尾自动附加 `[只读配额已用 k/N]`（及剩余 1 次/达上限收尾提示），并从 Challenger 工具集移除最易空耗额度的 `query_graph_history`（保留 `peek_intent_evidence` + `node_detail`）；
  - `db/graph_upgrades.go`：`BarrenStreakReport` 新增 `FindingslessTrailing` 与 `RecentFindingslessIntentIDs`，在 `ComputeBarrenStreak()` 中同步统计尾部连续 0 非 dismissed 漏洞的已结案意图数；
  - `server/challenger.go`：新增 `shouldTriggerChallenger` 双路径唤醒——除主条件 `barren_streak ≥ 3`（冷却 `≥ 3` 结案意图）外，新增兜底条件 `findingsless_trailing ≥ 12` 且具备**独立更宽冷却**（距上次任何 Challenger 运行与上次滑窗运行均需新完结 `≥ 10` 条意图）；同时新增 `hasOnlyClosedExplicitGoals` 守卫，显式目标均已结案时跳过触发，防止高防护或已达标任务空转刷屏。

---

## 二、测试与验证记录

- 新增回归测试：
  - `agent/chg042_evolution_fixes_test.go`（覆盖 2,200 rune 红线、4 处同改先判因与方向止损、`budget_tier` 对齐、`running_intents.recent_steps` 透出、`challengerWriteContext` 临界 30ms 超时脱离 + 父取消实时联动、预取证据 + `[只读配额已用 k/N]` + 移除 `query_graph_history`、`ComputeBarrenStreak` 12 条零漏洞滑窗计数与命中清零）
  - `server/chg042_probe_and_challenger_test.go`（覆盖探针 5 步环形缓冲、单行严格 `≤ 60` rune、`[ERR]` 标记、深拷贝防竞态、`shouldTriggerChallenger` 独立冷却与 `hasOnlyClosedExplicitGoals` 守卫）
- 真实命令与结果：
  - `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：**`已通过测试`**（双平台 0 警告）
  - 临时 PG `go test -race ./db ./agent ./server` + 精简提示词后 `go test -race -count=1 ./agent`：**`已通过测试`**（`db` 48.3s / `server` 147.3s / `agent` 16.1s，全绿 0 failures、0 data races）
  - `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.29-chg042' ./cmd/artex` + 临时 PG 实机启动冒烟（`INV-012`）：**`已通过测试`**（`GET /`=`200`、`GET /api/health`=`200`）
  - 远端实例热更与真实长跑效果评测（微切片比例、升档命中率、`get_worker_trace` 频次、Challenger 零超率）：**`尚未验证`**（待实机热更与长跑观察）

---

## 三、不变量核查与回退方式

- `INV-003`：已通过 `TestCHG042ChallengerWriteContextNearExpiryAndLiveParentCancel` 证实父任务取消会经 `context.AfterFunc` 毫秒级传播至写库上下文。
- `INV-012`：`-tags embedui` 编译与 `/` HTTP `200` 已验证；`plannerDefaultTmpl` / `workerDefaultTmpl` / `add_intent` / `kill_work` 均走 `CHG-012` 代码即真相自动同步，无未定制 DB 漂移，且保留用户 UI 定制。
- **回退方式**：`git revert <commit>`（无任何数据库 Schema 变更）。
