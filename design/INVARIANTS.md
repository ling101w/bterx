# BTERX 系统不变量清单（INVARIANTS）

本文件定义 BTERX 在任何演进或重构中**必须遵守的系统级约束**。每次架构级修改前，AI 必须逐条核查是否触碰以下不变量。

> 约束强度分级：**硬控制**（Go 代码/SQL/Hook 确定性拦截）、**部分硬控制**（结构与边界代码检查，语义部分依赖模型）、**部署约束**（构建参数与迁移规范）。

| 编号 | 不变量名称 | 约束内容 | 强度 | 源码落点 |
|---|---|---|---|---|
| **INV-001** | Planner 零目标执行红线 | Planner 绝对禁止直接执行 `Bash`、读写目标文件、发起目标 HTTP 请求或调用任意执行型 MCP 工具；终局评审阶段进一步收窄为只读+提审子集。 | 硬控制 | `agent/planner_policy.go` (`plannerToolNames`, `plannerToolAllowed`, `PreToolUse`) |
| **INV-002** | 执行控制、证据修订与结案裁决三权分离 | Planner 仅管执行调度与发起结案把关申请（`request_goal_review`），不得自行 `prove_goal` 关闭任务；`retract_fact` 仅追加不可覆盖的 `retraction_history` 修订证据；最终 `prove_goal` / `reject_goal_review` 裁决权归纯只读独立 Reviewer（代码层 `PreToolUse` 硬禁 Bash/联网/`verify_poc`/派单写工具）。 | 硬控制 | `agent/planner_policy.go`, `agent/reviewer.go` (`reviewerReadOnlyHooks`), `agent/tools.go` (`proveGoal`), `server/orchestration.go` |
| **INV-003** | 任务级终态不可被迟到结果覆盖 | 任务一旦进入 `done` / `failed` / `timeout`，迟到的 Worker 返回、Reviewer 返回、探针告警与规划判定不得改写终态。 | 硬控制 | `server/engine.go`, `server/reviewer.go`, `server/manager.go` |
| **INV-004** | 目标数据必须经 Nonce 围栏隔离 | 来自目标响应、资产元数据、同资产历史简报（`asset_briefs`）、客观终端交接及提审摘要等外部文本注入 Prompt 时，必须包裹单消息随机 Nonce 围栏，严禁与系统指令混写。 | 硬控制 | `agent/data_envelope.go`, `agent/worker.go`, `agent/reviewer.go`, `agent/dreamer.go` |
| **INV-005** | 任务级资产与工作目录严格隔离 | Worker 仅读写本意图专属 `<workDir>/tasks/<taskID>/i<intentID>/`（及系统托管的 `<taskDir>/briefs/`）；Reviewer 为全新纯只读内存会话（无文件写/Bash/联网能力且不继承原对话历史）；`kb_query` 强制校验 `KBScopeAuth`。 | 部分硬控制 | `agent/worker.go`, `agent/reviewer.go`, `agent/kb_query.go`, `guard/guard.go`, `db/assets.go` |
| **INV-006** | 全工具调用统一经 Pre/Post 护栏 | 无论 Worker/Reviewer 跑在原生 `pi --mode rpc` 还是内置 `norma`，所有工具调用（含 Pi 原生 `bash`/`read`/`write`/`edit`）必须过 `PreToolUse`（范围守卫 + 规则/Judge 审查）与 `PostToolUse` 审计。 | 硬控制 | `agent/worker_pi.go`, `guard/`, `intercept/` |
| **INV-007** | LLM 密钥与模型流量隔离 | Pi 子进程不直接接触真实上游 API Key，所有 LLM 请求经本地随机 Token 鉴权的 Go `pi_llm_proxy` 转发并受并发闸门管控；LLM `BaseURL` 主机必须加入 `NO_PROXY`，严禁被目标 MITM 代理劫持。 | 硬控制 | `server/pi_llm_proxy.go`, `agent/worker_pi.go` (`buildPiModelsJSON`, `buildPiEnv`) |
| **INV-008** | 当前实测证据优先 & 防假阴性 | 历史经验/机理卡/资产备注默认关闭自动注入，仅作按需查证提示；任何失败记录不得封死高价值面，仅表达窄范围失败边界；高影响/`observed` 事实缺证据自动降级 `unverified`。 | 部分硬控制 | `agent/worker.go`, `agent/commander.go`, `agent/asset_brief.go` |
| **INV-009** | 漏洞优先入库，验真与报告后置 | `report_finding` 不以流量绑定完整度或 `verify_poc` 作为 Worker 端硬阻塞门禁，也不走 Reviewer 审查；确保已触发漏洞第一时间落库，由下游 `reporter`/`retester` 使用 `verify_poc` 完成确定性验真与报告；Reviewer 仅在最后关闭任务/宣告目标达成时做纯只读把关。 | 硬控制 | `agent/tools.go` (`addFinding`), `agent/reviewer.go`, `server/orchestration.go` |
| **INV-010** | 协调者连续失败必须显式暂停 | `plannerLoop` 连续失败耗尽退避重试后，必须将任务置为 `Paused=true`（`paused_by_coordinator_failure`），严禁无声死循环空转或假完成。 | 硬控制 | `server/engine.go` |
| **INV-011** | 孤儿 `running` 意图可确定性自愈 | 服务重启或运行期异常导致 `state='running'` 失去存活进程句柄时，已产出结论的意图必须收口为 `done`（避免重复重跑），未产出的回退为 `open` 并留系统审计日志。 | 硬控制 | `server/engine.go` (`ReconcileZombieIntents`), `server/server.go:343` |
| **INV-012** | 嵌入式 WebUI 构建不变量 | 编译部署 `artex` 必须携带 `-tags embedui`（且 `server/webui/dist` 存在静态产物），否则根路径 `/` 返回 404；工具 Schema 或默认提示词更新时必须同步递增 `server/orchestration.go` 中的一次性迁移标志。 | 部署约束 | `server/webui_embed.go`, `server/orchestration.go` |
