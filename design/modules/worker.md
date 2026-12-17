# Worker 模块（自治执行者）

## 1. 设计目的

围绕领到的单条探索意图，在隔离目录 `<workDir>/tasks/<taskID>/i<intentID>/` 内端到端自主推进“指纹/入口采集 → JS 与配置分析 → 批量脚本探测 → 漏洞验证与纵深利用”，边发现边增量写回黑板，达成目标或走完可行变体后再收尾。

## 2. 输入

- **System Prompt（不可压缩不变量）**：角色纪律 + 流量留证说明 + 运行环境规约 + 当前意图任务书（含墙钟预算档位 `10m/20m/40m/60m`）+ 1 行物料/资产备注资源索引 + 任务操作约束。
- **首轮 User 消息（可降级上下文，Nonce 围栏包裹）**：精简 `graph_overview` + 意图锚定资产原始元数据 +（若是续租/换班）`WORKPAD.json` 或（若是强模型原地升档）分层 `terminal_evidence` + 低可信标注的前任 `WORKPAD.json`。

## 3. 输出

- 黑板写回：`insert_assets`、`record_fact`、`report_finding`、`save_material`
- 局部状态落盘：`WORKPAD.json`（≤6KB）、大输出溢出文件 `.tool-results/`（Pi）或 `cmd-output/`（Norma）

## 4. 运行时双后端（`baseline`）

| 维度 | 原生 `pi --mode rpc`（默认） | 内置 `norma` 会话（回退） |
|---|---|---|
| 切换条件 | 默认开启（`piWorkerEnabled() == true` 且配置了 `cfgResolver`） | `ARTEX_WORKER_RUNTIME=norma\|builtin\|off` |
| 原生工具 | `bash` / `read` / `write` / `edit` / `grep` / `find` / `ls` | `norma` SDK 内置工具集 |
| 护栏桥接 | `bterx-bridge.mjs` 截获 `tool_call` / `tool_result` 走本地 HTTP `/hook/pre-tool`、`/hook/post-tool` | 直接接入 `harness.HookRunner` |
| 预算主控 | **纯墙钟超时**（`quick 10m` / `standard 20m` / `deep 40m` / `endgame 60m`） | 墙钟超时 + `w.maxTurns` + `Settlement`（隐藏 Bash） |
| 大输出溢出 | `>24KB` 落 `.tool-results/`（头 600 + 尾 400 预览） | SDK `ToolOutputDir` 落 `cmd-output/` |
| 上下文压缩 | `session_before_compact` 调本地 `/checkpoint` 走确定性 `buildPiCheckpoint`（按意图/同资产隔离） | `compactionConfig` / 可选 `noa` |
| 实时时间感知 | 仅 System Prompt 首轮含启动时间，工具返回无实时时钟戳 | 仅 System Prompt 启动时间 |

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`runIntent`)、`agent/budget.go`、`agent/workpad.go`
- **下游**：`server/pi_llm_proxy.go`（Pi 模型请求）、`guard/` & `intercept/`（PreToolUse 门禁）、`agent/tools.go` & `tools_insert.go`（写黑板/资产）、`agent/subtask.go`（1 层快模型副手 `delegate_subtask`）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Worker 装配、预算接入与升档交接 | `agent/worker.go` | `workerDefaultTmpl`, `renderIntentTask`, `Worker.execute`, `renderObjectiveTerminalHandoff` |
| Pi RPC 适配、桥接扩展与检查点 | `agent/worker_pi.go` | `bterxPiBridgeJS`, `executeWithPi`, `buildPiCheckpoint`, `buildPiModelsJSON`, `buildPiEnv` |
| 墙钟预算档位 | `agent/budget.go` | `NormalizeIntentBudget`, `IntentRunTimeout` |
| 局部战术黑板 | `agent/workpad.go` | `LoadWorkpad`, `applyWorkpadUpdate`, `RenderWorkpadBlock`, `WorkpadDigest` |

## 7. 关联约束与决策

- **关联不变量**：`INV-004`、`INV-005`、`INV-006`、`INV-007`、`INV-008`、`INV-009`
- **关联决策**：[ADR-002](../decisions/ADR-002.md)、[ADR-003](../decisions/ADR-003.md)

## 8. 当前已知问题（`baseline`）

- 纯墙钟超时在慢思考强模型或上游 429 重试场景下容易提前腰斩有效探测。
- 同资产开启第 2 轮新意图时，缺少跨轮资产简报和强制换面纪律，易重复跑首轮扫测。
- 长跑会话中 Pi 工具返回无实时时钟戳，模型偶发时间感知失真。
