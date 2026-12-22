# BTERX 系统不变量清单（INVARIANTS）

本文件定义 BTERX 在任何演进或重构中**必须遵守的系统级约束**。每次架构级修改前，AI 必须逐条核查是否触碰以下不变量。

> 约束强度分级：**硬控制**（Go 代码/SQL/Hook 确定性拦截）、**部分硬控制**（结构与边界代码检查，语义部分依赖模型）、**部署约束**（构建参数与迁移规范）。

| 编号 | 不变量名称 | 约束内容 | 强度 | 源码落点 |
|---|---|---|---|---|
| **INV-001** | Planner 零目标执行红线 | Planner 绝对禁止直接执行 `Bash`、读写目标文件、发起目标 HTTP 请求或调用任意执行型 MCP 工具；终局评审阶段进一步收窄为只读+提审子集。 | 硬控制 | `agent/planner_policy.go` (`plannerToolNames`, `plannerToolAllowed`, `PreToolUse`) |
| **INV-002** | 执行控制、证据修订与目标验收边界清晰 | Planner 调度执行（`add_intent` / `steer_work` / `escalate_work` / `kill_work`）、修订证据（`retract_fact` 仅追加不可覆盖的 `retraction_history`，不物理删除）、并在核对本任务 `confirmed` 证据后通过 `prove_goal` 验收；三类权限在 `PlannerToolAuthority` 显式分区。 | 硬控制 | `agent/planner_policy.go`, `agent/tools.go` (`proveGoal`, `retractFact`), `server/orchestration.go` |
| **INV-003** | 任务级终态不可被迟到结果覆盖 | 任务一旦进入 `done` / `failed` / `timeout`，迟到的 Worker 返回、探针告警与规划判定不得改写终态。 | 硬控制 | `server/engine.go`, `server/manager.go` |
| **INV-004** | 目标数据必须经 Nonce 围栏隔离 | 来自目标响应、资产元数据、同资产历史简报（`asset_briefs`）与客观终端交接等外部文本注入 Prompt 时，必须包裹单消息随机 Nonce 围栏，严禁与系统指令混写。 | 硬控制 | `agent/data_envelope.go`, `agent/worker.go`, `agent/dreamer.go` |
| **INV-005** | 任务级资产与工作目录严格隔离 | Worker 仅读写本意图专属 `<workDir>/tasks/<taskID>/i<intentID>/`（及系统托管的 `<taskDir>/briefs/`）；`kb_query` 强制校验 `KBScopeAuth`。 | 部分硬控制 | `agent/worker.go`, `agent/kb_query.go`, `guard/guard.go`, `db/assets.go` |
| **INV-006** | 全工具调用统一经 Pre/Post 护栏 | 无论 Worker 跑在原生 `pi --mode rpc` 还是内置 `norma`，所有工具调用（含 Pi 原生 `bash`/`read`/`write`/`edit`）必须过 `PreToolUse`（范围守卫 + 规则/Judge 审查）与 `PostToolUse` 审计。 | 硬控制 | `agent/worker_pi.go`, `guard/`, `intercept/` |
| **INV-007** | LLM 密钥与模型流量隔离 | Pi 子进程不直接接触真实上游 API Key，所有 LLM 请求经本地随机 Token 鉴权的 Go `pi_llm_proxy` 转发，并与 Go 侧 Agent 共享 Profile 级 `max_concurrency` 并发信号量及 429 冷却闸门；LLM `BaseURL` 主机必须加入 `NO_PROXY`，严禁被目标 MITM 代理劫持。 | 硬控制 | `agent/request_limiter.go`, `server/pi_llm_proxy.go`, `agent/worker_pi.go` (`buildPiModelsJSON`, `buildPiEnv`) |
| **INV-008** | 当前实测证据优先 & 防假阴性 | 历史经验/机理卡/资产备注默认关闭自动注入，仅作按需查证提示；任何失败记录不得封死高价值面，仅表达窄范围失败边界；高影响/`observed` 事实缺证据自动降级 `unverified`。 | 部分硬控制 | `agent/worker.go`, `agent/commander.go`, `agent/asset_brief.go` |
| **INV-009** | 漏洞优先入库，验真与报告后置 | `report_finding` 不以流量绑定完整度、`verify_poc` 或同源去重检查作为硬阻塞门禁（同源重复仅返回非阻塞 `possible_same_origin_hint` 软提醒），确保已触发漏洞第一时间落库，由下游 `reporter`/`retester` 使用 `verify_poc` 完成确定性验真与报告。 | 硬控制 | `agent/tools.go` (`addFinding`), `agent/finding_dedup_hint.go`, `server/orchestration.go` |
| **INV-010** | 协调者连续失败必须显式暂停 | `plannerLoop` 连续失败耗尽退避重试后，必须将任务置为 `Paused=true`（`paused_by_coordinator_failure`），严禁无声死循环空转或假完成。 | 硬控制 | `server/engine.go` |
| **INV-011** | 孤儿 `running` 意图可确定性自愈 | 服务重启或运行期异常导致 `state='running'` 失去存活进程句柄时，已产出结论的意图必须收口为 `done`（避免重复重跑），未产出的回退为 `open` 并留系统审计日志。 | 硬控制 | `server/engine.go` (`ReconcileZombieIntents`), `server/server.go:343` |
| **INV-012** | 嵌入式 WebUI 构建不变量 | 编译部署 `artex` 必须携带 `-tags embedui`（且 `server/webui/dist` 存在静态产物），否则根路径 `/` 返回 404；工具 Schema 或默认提示词更新时必须同步递增 `server/orchestration.go` 中的一次性迁移标志。 | 部署约束 | `server/webui_embed.go`, `server/orchestration.go` |
| **INV-013** | 订阅广播 Channel 关闭同步与停机排空不变量 | 凡带异步发送者且由取消订阅关闭的 `chan`（如 `logSinkT.subs`、`broadcaster.subs`、`updateHub.subs`），非阻塞 `select` 发送与 `delete + close(ch)` 必须在同一互斥锁临界区内完成，严禁释放锁后再向外部拷贝出的 channel 发送或无锁 `close(ch)`；服务关闭 `Server.Close()` 必须取消根 context 并等待全部后台 goroutine（含 `Engine.StopAll`、凭据整理、归档、清理、代理巡检、侧问落盘及 `logSink.StopDB` 2s 限时日志排空）完成后再关闭数据库。 | 硬控制 | `server/logsink.go`, `server/broadcast.go`, `server/update.go`, `server/server.go`, `server/engine.go`, `server/credentials.go` |
| **INV-014** | 启动一次性迁移事务原子性不变量 | 所有由 `settings` 标志守卫的一次性启动迁移必须通过 `db.DB.RunOnceMigration` / `Server.runOnceMigration` 在单个 PostgreSQL 事务与按 flag 隔离的 `pg_advisory_xact_lock` 内执行：业务变更与 `flag="true"` 必须原子同提交；任一步骤出错必须整事务回滚、记录日志且**禁止**写入完成标志，严禁 `defer SetSetting(flag, "true")` 或忽略数据库写错误。 | 硬控制 | `db/migrations.go`, `server/orchestration.go`, `server/credentials.go`, `server/finding_cases.go`, `server/finding_traffic.go`, `server/finding_workflow.go` |
