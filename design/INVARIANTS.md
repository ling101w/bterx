# BTERX 系统不变量清单（INVARIANTS）

本文件定义 BTERX 在任何迭代或重构中**必须遵守的系统级红线**。修改代码或架构前需逐条核对是否触碰以下不变量。

> 约束强度：**硬控制**（代码/SQL/Hook 确定性拦截）、**部分硬控制**（边界由代码校验，语义部分依赖模型）、**部署约束**（编译与迁移规范）。

| 编号 | 不变量名称 | 约束内容 | 强度 | 源码落点 |
|---|---|---|---|---|
| **INV-001** | Planner 零目标执行红线 | Planner 严禁直接执行 `Bash`、读写目标文件、发起目标 HTTP 请求或调用任意执行型 MCP 工具；终局验收阶段进一步收窄为只读 + 验收子集。 | 硬控制 | `agent/planner_policy.go` (`plannerToolNames`, `plannerToolAllowed`, `PreToolUse`) |
| **INV-002** | 控制、修订与验收权限分区 | Planner 的三类写操作在 `PlannerToolAuthority` 中显式分离：执行控制（`add_intent` / `steer_work` / `escalate_work` / `kill_work`）、证据修订（`retract_fact` 仅追加审计记录，严禁物理删节点）、目标验收（核对本任务 `confirmed` 证据后调 `prove_goal`）。 | 硬控制 | `agent/planner_policy.go`, `agent/tools.go`, `server/orchestration.go` |
| **INV-003** | 任务终态不可被迟到结果覆盖 | 任务一旦进入 `done` / `failed` / `timeout`，迟到的 Worker 返回、探针告警与规划判定不得改写终态。 | 硬控制 | `server/engine.go`, `server/manager.go` |
| **INV-004** | 外部数据经 Nonce 围栏隔离 | 目标响应、资产元数据、同资产实时投影与终端交接等外部文本注入 Prompt 时，必须包裹单消息随机 Nonce 围栏，禁止与系统指令混写。 | 硬控制 | `agent/data_envelope.go`, `agent/worker.go`, `agent/dreamer.go`, `agent/challenger.go` |
| **INV-005** | 任务资产与目录严格隔离 | Worker 仅可读写本意图专属 `<workDir>/tasks/<taskID>/i<intentID>/`；`kb_query` 强制校验 `KBScopeAuth`。 | 部分硬控制 | `agent/worker.go`, `agent/kb_query.go`, `guard/guard.go`, `db/assets.go` |
| **INV-006** | 全工具统一经 Pre/Post 护栏 | 无论 Worker 运行在 `pi --mode rpc` 还是内置 `norma`，所有工具调用必须经过 `PreToolUse`（范围守卫 + 规则/Judge 审查）与 `PostToolUse` 审计。 | 硬控制 | `agent/worker_pi.go`, `guard/`, `intercept/` |
| **INV-007** | LLM 密钥与统一并发流控隔离 | Pi 子进程不接触真实上游 API Key，所有 LLM 请求经随机 Token 鉴权的本地 `pi_llm_proxy` 转发，并与 Go 侧 Agent 共享 Profile 级 `max_concurrency` 信号量与 429 冷却闸门；LLM `BaseURL` 主机必须加入 `NO_PROXY`，严禁被目标 MITM 代理劫持。 | 硬控制 | `agent/request_limiter.go`, `server/pi_llm_proxy.go`, `agent/worker_pi.go` |
| **INV-008** | 当前实测优先与防假阴性 | 离线知识库与资产备注默认不自动注入，仅按需查证；窄范围失败不得封死高价值面；高影响或 `observed` 事实缺实证时自动降级为 `unverified`。 | 部分硬控制 | `agent/worker.go`, `agent/commander.go`, `agent/asset_brief.go` |
| **INV-009** | 漏洞优先入库，验真与报告后置 | `report_finding` 不以流量绑定完整度、`verify_poc` 或同源去重作为硬阻塞门禁（同源重复仅返回非阻塞软提醒），确保已触发漏洞第一时间落库，由下游 `reporter`/`retester` 完成确定性验真与成文。 | 硬控制 | `agent/tools.go`, `agent/finding_dedup_hint.go`, `server/orchestration.go` |
| **INV-010** | 协调者连续失败必须显式暂停 | `plannerLoop` 连续失败耗尽重试后，必须将任务置为 `Paused=true`（`paused_by_coordinator_failure`），严禁无声空转或假完成。 | 硬控制 | `server/engine.go` |
| **INV-011** | 孤儿 `running` 意图确定性自愈 | 服务重启或异常导致 `state='running'` 失去存活句柄时，已产出结论的意图自动收口为 `done`，未产出的回退 `open` 并记审计日志。 | 硬控制 | `server/engine.go` (`ReconcileZombieIntents`), `server/server.go` |
| **INV-012** | 嵌入式 WebUI 与代码即真相目录同步 | 编译部署 `artex` 必须携带 `-tags embedui`（且存在 `server/webui/dist` 静态产物）；内置 Prompt 与内置工具默认绑定由代码作为唯一真相（`SyncSystemPrompt` / `SyncSystemTool`），仅在人工显式编辑（`updated_by!='system'` / `user_customized=true`）时保留覆盖。 | 部署约束 | `server/webui_embed.go`, `db/config.go`, `db/tools.go`, `server/orchestration.go` |
| **INV-013** | 广播 Channel 关闭同步与停机排空 | 订阅广播 channel 的非阻塞发送与 `delete + close(ch)` 必须在同一互斥锁内完成；`Server.Close()` 必须取消根 context 并等待全部后台协程与 `logSink.StopDB`（2s 有界排空）完成后再关闭数据库。 | 硬控制 | `server/logsink.go`, `server/broadcast.go`, `server/update.go`, `server/server.go`, `server/engine.go` |
| **INV-014** | 启动一次性迁移事务原子性 | 所有启动期一次性迁移必须通过 `db.DB.RunOnceMigration` / `Server.runOnceMigration` 在单事务 + `pg_advisory_xact_lock` 内执行：业务变更与完成标志原子同提交，任一步失败整事务回滚且不落标志。 | 硬控制 | `db/migrations.go`, `server/orchestration.go`, `server/credentials.go`, `server/finding_cases.go`, `server/finding_traffic.go`, `server/finding_workflow.go` |
