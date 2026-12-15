# Worker 运行时改造：按需留证代理、原生 `pi` 生态与机理知识库

本文档记录围绕 Worker 执行链路的三项解耦与增强改动及对应配置开关。

## 1. 按需 MITM 录制代理（不再全局劫持 Worker 流量）

- **问题**：此前开启流量录制后，所有 Worker 的 `Bash`/`WebFetch` 以及 `pi` 进程本身都会被全局注入 `HTTP_PROXY`/`HTTPS_PROXY` + 自签 MITM CA，导致高频扫描撞单文件 SQLite 写锁、非标准 TLS 客户端失败、协议级探测报文被改写，且 `pi` 自身调用 LLM API 的流量也可能串流进目标代理。
- **当前实现**：
  - `server/manager.go` 拆分 `EgressProxyAddr()`（纯转发出口代理，不含 MITM）与 `RecordingProxyAddr()`（MITM 录制代理）；`server/task_llm.go` 对 Worker 分别注入二者。
  - 默认模式下 Worker（含 `delegate_subtask` 副手与 `pi` 运行时）仅走直连或纯转发出口代理，不全局注入 MITM 代理或 MITM CA。
  - 当流量录制开启时，自动在 `<runDir>/.bin/bterx-capture` 生成可执行 wrapper 并加入 `PATH`，同时提供 `ARTEX_RECORD_PROXY` / `ARTEX_RECORD_CA`。Worker 在复现确认或留存基线/证明流量时，只需在命令前加 `bterx-capture <cmd>`（如 `bterx-capture curl -i ...`），再通过 `traffic_search`/`traffic_get`/`bind_finding_traffic` 完成证据绑定。
  - `agent/worker_pi.go` 中 `buildPiEnv` 自动将当前 LLM `BaseURL` 主机加入 `NO_PROXY`/`no_proxy`，杜绝模型请求误走目标扫描代理。
  - **兼容开关**：设置 `ARTEX_FORCE_MITM_PROXY=1` 可恢复旧版全局 MITM 注入行为。

## 2. 默认原生 `pi` Worker 运行时与工具安全护栏

- **默认运行时与开局模式**：
  - Worker 默认运行在原生 `pi --mode rpc` 运行时（[agent/worker_pi.go](../agent/worker_pi.go) `piWorkerEnabled()` 默认返回 `true`，在 `agent/worker.go` 由 `usePi := piWorkerEnabled() && w.cfgResolver != nil` 分流）；设置 `ARTEX_WORKER_RUNTIME=norma`（或 `builtin`/`off`/`false`/`0`）可显式回退内置 `norma` 会话循环。
  - 创建任务的 `seed_first_intent` 前后端默认改为 `true`（省略或未显式传 `false` 时，建任务即下发 `origin="seed"` 初始意图由 Worker 直接领取开跑；显式传 `false` 可切回先 Planner 规划再执行）。
- **原生生态与安全护栏**：
  - 默认原生模式下，移除 `--no-extensions`、`--no-skills`、`--no-prompt-templates` 及限制性 `--tools` 白名单，仅保留无头运行所需的 `--no-themes`、`--offline` 与默认的 `--no-context-files`（防误读宿主机上级仓库 `AGENTS.md`/`CLAUDE.md`）。
  - 自动挂载 BTERX 的 Skill 目录（`--skill`，来自 `server.skillDir`、`ARTEX_SKILL_DIR`、`ARTEX_PI_SKILL_DIRS`、`<workDir>/skills`、`<workDir>/../skills`）及外部扩展（`-e`，来自 `ARTEX_PI_EXTENSIONS`、`ARTEX_PI_EXTENSIONS_DIR`、`<workDir>/pi-extensions`、`<workDir>/../pi-extensions`）。
  - `bterx-bridge.mjs` 新增 `pi.on("tool_call", ...)` → `POST /hook/pre-tool` 与 `pi.on("tool_result", ...)` → `POST /hook/post-tool`，将 `pi` 原生小写工具名（`bash`/`write`/`edit`/`read`/`grep`/`find`/`ls`）归一化为 `Bash`/`Write`/`Edit`/`Read`/`Grep`/`Glob`/`LS` 后接入 BTERX 完整 `PreToolUse` / `PostToolUse` 链路（`guard` 范围守卫、`intercept` 规则与模型审查、Planner 实时 `steer_work` 及 Watchdog 纠偏），并支持参数原地改写。
  - **可选开关**：
    - `ARTEX_PI_STRICT_ISOLATION=1`：恢复旧版强隔离参数；
    - `ARTEX_PI_CONTEXT_FILES=1`：允许 `pi` 加载上下文文件。

## 3. 当前证据优先的按需机理知识库（`knowledge/mechanisms/`）

- **核心原则**：经验/机理卡与资产备注仅为**查证提示**，不是当前目标的事实、授权或验收标准；**默认关闭自动注入**（仅在显式设置 `ARTEX_AUTO_INJECT_NOTES=1` / `ARTEX_AUTO_INJECT_CARDS=1` 时启用），防止旧经验抢先接管调度或覆盖当前实测证据。
- **元数据与作用域权限**：每张卡片在 YAML Frontmatter 中声明 `source`（来源）、`scope`（`generic` | `company` | `project`）、`applicable_when`（适用条件）与 `invalidation_conditions`（失效条件）（见 [knowledge/mechanisms/README.md](../knowledge/mechanisms/README.md)）。`kb_query` 通过 `KBScopeAuth` 强制校验跨项目/跨企业权限，绝不按同名对象跨任务串读。
- **按需检索工具**：
  - `kb_query(query, tech, signal, category, limit)`：支持按 `tech` / `signal` 结构化过滤与 Frontmatter 加权排序，返回带溯源/适用/失效条件的摘要与路径指针，由 Worker 按需 `read(path, offset, limit)` 精读。
  - `list_asset_notes(asset_ids)`：严格限于当前任务 `exploration_id` 与本任务可见资产 ID 的按需资产备注查阅。

## 4. 权力分离与运行时可靠性保障

- **执行控制 vs 证据修订分离**：`steer_work` / `kill_work` / `add_intent` 归属 `execution_control`；`retract_fact` 归属 `evidence_revision`，只修订状态并在 `payload.retraction_history` 中追加不可覆盖的理由与历史，不删除节点且默认 `cascade_stop_intents=false`（返回 `dependent_active_intent_ids` 供协调者显式决策）。
- **探针事件幂等去重与派单去重**：`Task.enqueueRuntimeTrigger` 对探针告警/完成/发现等运行事件按稳定键在去重窗口内幂等吸收；`add_intent` 对活跃重复意图（同 `idempotency_key` 或同归一化摘要+资产）幂等复用，避免重复派单。
- **终态防迟到结果覆盖**：任务一旦进入 `done` / `failed` / `timeout`，迟到的运行事件、Worker 结果与协调者完成判定均被忽略，绝不改写已提交终态。
- **协调者连续失败明确暂停**：`Engine.plannerLoop` 在协调者退避重试耗尽后显式将任务置为 `Paused=true`、`PauseReason="paused_by_coordinator_failure"` 并停止空转（参见普通文档任务回归测试 `server/coordinator_reliability_test.go`）。
