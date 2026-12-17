# Worker 模块（自治执行者 · 同步承载 Reviewer 运行时）

## 1. 设计目的

围绕领到的单条探索意图，在隔离目录 `<workDir>/tasks/<taskID>/i<intentID>/` 内端到端自主推进“指纹/入口采集 → JS 与配置分析 → 批量脚本探测 → 漏洞验证与纵深利用”，边发现边增量写回黑板，达成目标或走完可行变体后再收尾。同时，`v2` 的独立结案 Reviewer 也复用 `Worker` 持有的 LLM Provider 与会话封装，在进程内以**纯只读模式**执行关任务把关。

## 2. 输入

- **System Prompt（不可压缩不变量）**：角色纪律 + 流量留证说明 + 运行环境规约 + 当前意图任务书（含 Planner 自定或兜底的 `tool_budget` 工具次数主预算 + 宽限 + 放宽后的墙钟安全上限）+ 同资产第 ≥2 轮换面纪律（`RenderAssetPivotDirective`）+ 1 行可选物料库/资产备注资源索引 + 任务操作约束。
- **首轮 User 消息（可降级上下文，Nonce 围栏包裹）**：精简 `graph_overview` + 意图锚定资产原始元数据 + 同资产历史简报 `briefs/asset_<id>.md` 尾部摘要（含历史轮真实产出文件清单）+（若是强模型原地升档）分层客观 `terminal_evidence`（`v2` 已彻底移除低可信弱模型 `WORKPAD.json` 注入）。

## 3. 输出

- 实时文本进展摘要（每轮工具调用前 1 句话，供 `supervisor_probe` 抓取为 `last_progress_note`）
- 黑板写回：`insert_assets`、`record_fact`、`report_finding`、按需可选 `save_material`（多账号/跨子域复测凭据场景）
- 局部产物落盘：工作目录真实脚本与输出文件、大输出溢出文件 `.tool-results/`（Pi）或 `cmd-output/`（Norma）；`v2` 已退役 `WORKPAD.json` 与 `update_workpad` 工具
- 轮末系统自动生成：`<taskDir>/briefs/asset_<id>.md`（从本轮 findings/facts + `runDir` 真实产物文件确定性合成追加）

## 4. 运行时双后端（`v2` · 均保留）

| 维度 | 原生 `pi --mode rpc`（默认） | 内置 `norma` 会话（回退保留） |
|---|---|---|
| 切换条件 | 默认开启（`piWorkerEnabled() == true` 且配置了 `cfgResolver`） | `ARTEX_WORKER_RUNTIME=norma\|builtin\|off` |
| 原生工具 | `bash` / `read` / `write` / `edit` / `grep` / `find` / `ls` | `norma` SDK 内置工具集 |
| 护栏桥接 | `bterx-bridge.mjs` 截获 `tool_call` / `tool_result` 走本地 HTTP `/hook/pre-tool`、`/hook/post-tool` | 直接接入 `harness.HookRunner` |
| 预算主控（`v2`） | **工具调用次数主控**：优先用 Planner 指定的 `tool_budget`（30~600），否则按兜底档（`quick 80+10` / `standard 180+15` / `deep 300+15` / `endgame 400+20`）；达主预算发 live `steer` 收尾提醒，耗尽宽限 `abort`（`ReasonMaxTurns`）；墙钟退居放宽后的安全兜底 | `opts.MaxTurns = toolBudgetCalls` + `Settlement`（隐藏 Bash）+ 墙钟安全兜底 |
| 大输出溢出 | `>24KB` 落 `.tool-results/`（头 600 + 尾 400 预览） | SDK `ToolOutputDir` 落 `cmd-output/` |
| 上下文压缩 | `session_before_compact` 调本地 `/checkpoint` 走确定性 `buildPiCheckpoint`（按意图/同资产隔离 + 含 `briefs/asset_<id>.md` 尾部，不再注入 `WORKPAD`） | `compactionConfig` / 可选 `noa` |
| 实时时间感知 | `tool_result` 在 `PostToolUse` 审计之后追加 `⏱ 现在(UTC+8) HH:MM` | 仅 System Prompt 启动时间 |
| Reviewer 复用（`v2`） | 独立结案把关官不启 Pi 子进程、零 Bash/联网，直接进程内纯只读复用 `Worker` 的 Provider 与 `agentcore.NewSession` | 同左（`Worker.ReviewGoal`，硬限只读工具白名单 + `prove_goal`/`reject_goal_review`） |

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`runIntent`)、`server/reviewer.go` (`Engine.RequestGoalReview`)、`agent/budget.go`、`agent/asset_brief.go`
- **下游**：`server/pi_llm_proxy.go`（Pi 模型请求）、`guard/` & `intercept/`（PreToolUse 门禁）、`agent/tools.go` & `tools_insert.go`（写黑板/资产）、`agent/subtask.go`（1 层快模型副手 `delegate_subtask`）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Worker 装配、预算接入与退出落盘 | `agent/worker.go` | `workerDefaultTmpl`, `renderIntentTask`, `Worker.execute`, `renderObjectiveTerminalHandoff`, `SetVerifier` |
| Reviewer 复用执行入口 | `agent/reviewer.go` | `Worker.ReviewGoal`, `ReviewerTools`, `reviewerDefaultTmpl` |
| Pi RPC 适配、桥接扩展、预算收尾与检查点 | `agent/worker_pi.go` | `bterxPiBridgeJS`, `executeWithPi`, `buildPiCheckpoint`, `buildPiModelsJSON`, `buildPiEnv` |
| 工具调用主预算与墙钟安全上限 | `agent/budget.go` | `MinToolBudget`(30), `MaxToolBudget`(600), `NormalizeToolBudget`, `ToolCallBudget`, `IntentToolCallBudget`, `graceForToolBudget` |
| 同资产跨轮简报、目录产物提取与换面纪律 | `agent/asset_brief.go` | `LoadAssetBrief`, `AppendAssetBrief`, `listRunDirArtifacts`, `CountPriorAssetRounds`, `RenderAssetPivotDirective`, `RecordIntentAssetBriefs` |

## 7. 关联约束与决策

- **关联不变量**：`INV-003`、`INV-004`、`INV-005`、`INV-006`、`INV-007`、`INV-008`、`INV-009`
- **关联决策**：[ADR-002](../decisions/ADR-002.md)、[ADR-003](../decisions/ADR-003.md)、[ADR-004](../decisions/ADR-004.md)、[ADR-005](../decisions/ADR-005.md)

## 8. 当前已知问题与待观测点（`v2`）

- 超过 8 个锚定资产的广度扫测意图主动跳过 `briefs/asset_<id>.md` 写入，避免广播噪音污染单资产简报。
- 退役 `WORKPAD.json` 后仅靠 `last_progress_note` + `briefs/`（含真实目录文件）+ 分层客观终端输出在极长单意图下的连续性表现，待 [EXP-002](../experiments/EXP-002-v1-vs-v2.md) 实测验证。
