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

## 2. 放开原生 `pi` 生态并补齐工具安全护栏

- **问题**：此前 `executeWithPi` 硬编码了 `--no-extensions --no-skills --no-prompt-templates --tools ...` 锁死了原生 `pi` 生态，且 `pi` 原生 `bash`/`write`/`edit` 工具绕过了 BTERX 的 `guard` 与 `intercept` 审查。
- **当前实现**：
  - 默认原生模式下，移除 `--no-extensions`、`--no-skills`、`--no-prompt-templates` 及限制性 `--tools` 白名单，仅保留无头运行所需的 `--no-themes`、`--offline` 与默认的 `--no-context-files`（防误读宿主机上级仓库 `AGENTS.md`/`CLAUDE.md`）。
  - 自动挂载 BTERX 的 Skill 目录（`--skill`，来自 `server.skillDir`、`ARTEX_SKILL_DIR`、`ARTEX_PI_SKILL_DIRS`、`<workDir>/skills`、`<workDir>/../skills`）及外部扩展（`-e`，来自 `ARTEX_PI_EXTENSIONS`、`ARTEX_PI_EXTENSIONS_DIR`、`<workDir>/pi-extensions`、`<workDir>/../pi-extensions`）。
  - `bterx-bridge.mjs` 新增 `pi.on("tool_call", ...)` → `POST /hook/pre-tool` 与 `pi.on("tool_result", ...)` → `POST /hook/post-tool`，将 `pi` 原生小写工具名（`bash`/`write`/`edit`/`read`/`grep`/`find`/`ls`）归一化为 `Bash`/`Write`/`Edit`/`Read`/`Grep`/`Glob`/`LS` 后接入 BTERX 完整 `PreToolUse` / `PostToolUse` 链路（`guard` 范围守卫、`intercept` 规则与模型审查、Planner 实时 `steer_work` 及 Watchdog 纠偏），并支持参数原地改写。
  - **可选开关**：
    - `ARTEX_PI_STRICT_ISOLATION=1`：恢复旧版强隔离参数；
    - `ARTEX_PI_CONTEXT_FILES=1`：允许 `pi` 加载上下文文件。

## 3. 结构化机理与差分核查知识库（`knowledge/mechanisms/`）

- **设计原则**：字典文件归入独立 `wordlists/` 目录供程序工具消费；面向强代码基座模型的知识库采用结构化**“前置指纹/触发特征 → 底层解析与边界原理 → 最小区分探针 → 常见拦截点与等价变形维度 → 真伪确认与排误判据”**卡片（见 [knowledge/mechanisms/README.md](../knowledge/mechanisms/README.md)）。
- **检索与推送**：
  - `agent/mechanism_cards.go` 实现零依赖 YAML Frontmatter 解析器与 `MatchMechanismCards` 确定性匹配：Worker 启动时按目标资产技术栈与意图文本零成本推送最多 3 条高相关机理卡摘要与文件路径指针，按需 `read(path, offset, limit)` 精读全文。
  - `agent/kb_query.go` 升级 `kb_query(query, tech, signal, category, limit)`，支持仅传 `tech`/`signal` 结构化过滤，并对命中 Frontmatter 触发条件的机理卡显著加权排序及展示关联 `skills`。
