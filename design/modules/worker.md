# Worker 模块（自治执行者）

## 1. 设计目的

围绕领到的单条探索意图，在隔离目录 `<workDir>/tasks/<taskID>/i<intentID>/` 内端到端自主完成“指纹与入口采集 → 前端/配置分析 → 批量脚本探测 → 漏洞验证与纵深利用”，边发现边增量写回共享黑板（同源 IP/共享后端的多别名漏洞合并登记为 1 条），达成意图或穷尽可行变体后再收尾。

## 2. 输入上下文

- **System Prompt（静态不可压缩）**：角色纪律 + 流量留证说明 + 运行环境规约 + 当前意图任务书（含工具次数主预算 `tool_budget`、宽限步数与墙钟安全上限）+ 同资产第 ≥2 轮换面提醒（`RenderAssetPivotDirective`）+ 可选物料库/知识库按需索引 + 任务操作约束。
- **首轮 User 消息（Nonce 围栏包裹）**：精简全局态势摘要 + 意图锚定资产元数据 + 同资产跨轮简报 `briefs/asset_<id>.md` 尾部摘要（含历史轮真实产物文件清单）+（若为原地升档任务）分层客观终端输出 `terminal_evidence`。

## 3. 输出与落盘产物

- **实时进展摘要**：每次工具调用前输出 1 句话进展，由 `supervisor_probe` 实时捕获为 `last_progress_note` 透出给 Planner 与前端。
- **黑板结构化写回**：`insert_assets`、`record_fact`、`report_finding`，跨账号/跨子域复测场景按需使用 `save_material` / `get_material`。
- **工作目录产物**：本意图脚本与结果文件、大输出溢出文件（Pi 落 `.tool-results/`，Norma 落 `cmd-output/`）。
- **轮末自动简报**：意图结束时代码确定性汇总本轮 findings、facts 与目录真实产物清单，追加写入 `<taskDir>/briefs/asset_<id>.md`（超过 8 个锚定资产的广度扫描意图自动跳过，防止广播噪音污染单资产简报）。

## 4. 双运行时后端

| 维度 | 原生 `pi --mode rpc`（默认） | 内置 `norma` 会话（回退后端） |
|---|---|---|
| 启用条件 | 默认开启（`piWorkerEnabled() == true` 且配置了 `cfgResolver`） | `ARTEX_WORKER_RUNTIME=norma\|builtin\|off` |
| 原生工具 | `bash` / `read` / `write` / `edit` / `grep` / `find` / `ls` | `norma` SDK 内置工具集 |
| 护栏桥接 | `bterx-bridge.mjs` 拦截 `tool_call` / `tool_result`，经本地随机 Token HTTP 桥接调宿主机 `/hook/pre-tool` 与 `/hook/post-tool` | 直接挂接 `harness.HookRunner` |
| 预算主控 | **工具调用次数主控**：使用 Planner 指定的 `tool_budget`（`30~600`）或兜底档（`quick 80+10` / `standard 180+15` / `deep 300+15` / `endgame 400+20`）；到达主预算时发实时 `steer` 收尾提醒，耗尽宽限触发 `abort`（`ReasonMaxTurns`）；墙钟作为安全兜底 | `opts.MaxTurns = toolBudgetCalls` + `Settlement` 收尾轮 + 墙钟安全兜底 |
| 大输出溢出 | `>24KB` 自动落盘 `.tool-results/`（上下文仅留头 600 + 尾 400 字符预览） | SDK `ToolOutputDir` 落 `cmd-output/` |
| 上下文压缩 | `session_before_compact` 调本地 `/checkpoint` 走确定性 `buildPiCheckpoint` | `compactionConfig` 摘要压缩 |
| 实时时间感知 | `tool_result` 在 `PostToolUse` 审计后追加 `⏱ 现在(UTC+8) HH:MM` | System Prompt 注入启动时间 |

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`runIntent`)、`agent/budget.go`、`agent/asset_brief.go`
- **下游**：`server/pi_llm_proxy.go`（LLM 上游代理）、`guard/` & `intercept/`（安全护栏）、`agent/tools.go` & `tools_insert.go`（黑板写回）、`agent/subtask.go`（快模型副手 `delegate_subtask`）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Worker 装配、预算接入与退出落盘 | `agent/worker.go` | `workerDefaultTmpl`, `renderIntentTask`, `Worker.execute`, `renderObjectiveTerminalHandoff` |
| 同源多别名非阻塞去重软提醒 | `agent/finding_dedup_hint.go` | `detectSameOriginFindingHint` |
| Pi RPC 适配、桥接扩展、预算收尾与检查点 | `agent/worker_pi.go` | `bterxPiBridgeJS`, `executeWithPi`, `buildPiCheckpoint`, `buildPiModelsJSON`, `buildPiEnv` |
| 工具调用预算与墙钟安全上限 | `agent/budget.go` | `MinToolBudget`(30), `MaxToolBudget`(600), `NormalizeToolBudget`, `IntentToolCallBudget`, `graceForToolBudget` |
| 同资产跨轮简报、目录产物提取与换面提醒 | `agent/asset_brief.go` | `LoadAssetBrief`, `AppendAssetBrief`, `listRunDirArtifacts`, `RenderAssetPivotDirective`, `RecordIntentAssetBriefs` |

## 7. 关联约束

- **关联不变量**：`INV-003`、`INV-004`、`INV-005`、`INV-006`、`INV-007`、`INV-008`、`INV-009`

## 8. TODO：Worker 轻型容器化隔离规划

> **状态**：`TODO（尚未实现）` — 当前 Worker 仍以宿主机子进程（`exec.Command` + `Setpgid`）运行。

由于 Pi RPC 模式下真实上游 LLM API Key、PostgreSQL 连接与安全护栏均留在宿主机 Go 进程侧，Worker 子进程仅通过随机 Token HTTP Bridge + stdin/stdout JSON-RPC + 单意图隔离目录与宿主机交互，具备天然的轻型容器化条件：

- [ ] **运行时形态**：每任务启 1 个轻量常驻容器（挂载 `<taskDir>:/work`），各意图通过 `docker exec -i` 跑 `pi --mode rpc`，冷启动 <100ms，任务结束统一回收；强隔离场景可选每意图一次性容器或 gVisor (`runsc`) / Kata。
- [ ] **Unix Domain Socket 桥接**：将 `startPiBridgeServerFull` 从 `127.0.0.1:0` 升级为挂载 Unix Socket，容器内 `bterx-bridge.mjs` 经 Socket 回连宿主机工具/护栏/`pi_llm_proxy`，不暴露宿主机端口。
- [ ] **路径映射与网络边界**：Bridge 层完成 `/work <-> <hostRunDir>` 双向映射；容器走独立 bridge 网络经代理出网（禁用 `--network=host`），硬拦截宿主机 `127.0.0.1`、PG `5432` 与云元数据 `169.254.169.254`。
- [ ] **工具镜像与资源硬限**：维护 Debian-slim/Alpine 工具镜像（`node/pi`、`python3`、`curl` 与常用扫描 CLI），强制 `--memory=1g --cpus=1 --pids-limit=256 --cap-drop=ALL --security-opt=no-new-privileges`。
