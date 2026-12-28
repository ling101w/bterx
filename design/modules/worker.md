# Worker 模块（自治执行者）

## 1. 设计目的

围绕领到的单条探索意图，在隔离目录 `<workDir>/tasks/<taskID>/i<intentID>/` 内端到端自主完成“指纹与入口采集 → 前端/配置分析 → 批量脚本探测 → 漏洞验证与纵深利用”，边发现边增量写回共享黑板（同源 IP/共享后端的多别名漏洞合并登记为 1 条），达成意图或穷尽可行变体后再收尾。

## 2. 输入上下文

- **System Prompt（静态不可压缩）**：角色纪律 + 流量留证与透明身份/加签代理头说明（`X-Bterx-Identity` / `X-Bterx-Mutator`）+ 5 行 SRC 专项原语场景路由（`workerSRCPrimitivesNote`）+ 运行环境规约 + 工具箱速览（含 `bterx_tools_discover`/`bterx_tools_call`）+ 当前意图任务书（含 `tool_budget`、宽限步数与墙钟安全上限，审批等待期间自动冻结扣时上限 30m）+ 同资产第 ≥2 轮换面提醒 + 按需资源与动态 SRC 工作台索引（`BuildWorkerSRCWorkbenchIndex`，空配置 0 字符损耗，有配置直出密封身份名/加签器/待测覆盖/脏对象/≤400 字短偏好）+ 任务操作约束。
- **首轮 User 消息（Nonce 围栏包裹）**：精简全局态势摘要 + 意图锚定资产元数据 + **同资产 PG 实时投影交接**（`RenderProjectedAssetBriefs`，启动时直接从 PG 实时投影 findings / `dead_end` / facts / 历史轮次及目录产物，自动剔除 `retracted`/`superseded` 毒节点；超预算时显式附 `body_delivered: false` 与未展开节点 ID 列表引导 `node_detail` 按需拉取）+（若为原地升档任务）分层客观终端输出 `terminal_evidence`。

## 3. 输出与落盘产物

- **实时进展摘要**：每次工具调用前输出 1 句话进展，由 `supervisor_probe` 实时捕获为 `last_progress_note` 透出给 Planner 与前端。
- **黑板结构化写回与零 LLM 密封凭据桥接**：`insert_assets`、`record_fact`、`report_finding`，跨账号/跨子域复测场景按需使用 `save_material` / `get_material`；当 `save_material(kind="credential")` 含真实 HTTP 凭据（`Authorization` / `Cookie` / `X-Auth-Token` / JWT）与目标域名时，后端经 `vault.ExtractSessionFromCredentialText` 零 LLM 确定性自动密封写入 `task_identities`（`mat_<id>`），立即供同任务所有 Worker 通过 `identity_list` / `identity_diff` / `http_send(identity_id=...)` 与透明 MITM 注入复用。
- **工作目录产物**：本意图脚本与结果文件、大输出溢出文件（Pi 落 `.tool-results/`，Norma 落 `cmd-output/`）。
- **零写回退场兜底**：不再落盘静态 `briefs/asset_<id>.md` 文件（PG 实时投影是唯一交接真相）；当意图未向图谱写回任何节点但产生了末轮分析结论时，仅在意图自身目录下留一份 ≤1.2KB 的 `.exit-summary.txt` 供同资产下一轮实时投影按需引用。

## 4. 双运行时后端

| 维度 | 原生 `pi --mode rpc`（默认） | 内置 `norma` 会话（回退后端） |
|---|---|---|
| 启用条件 | 默认开启（`piWorkerEnabled() == true` 且配置了 `cfgResolver`） | `ARTEX_WORKER_RUNTIME=norma\|builtin\|off` |
| 原生工具 | `bash` / `read` / `write` / `edit` / `grep` / `find` / `ls` | `norma` SDK 内置工具集 |
| 护栏桥接 | `bterx-bridge.mjs` 拦截 `tool_call` / `tool_result`，经本地随机 Token HTTP 桥接调宿主机 `/hook/pre-tool` 与 `/hook/post-tool` | 直接挂接 `harness.HookRunner` |
| 预算主控与收尾门禁 | **工具调用次数主控 + 硬收尾门禁**：使用 Planner 指定的 `tool_budget`（`30~600`）或兜底档（`quick 80+10` / `standard 180+15` / `deep 300+15` / `endgame 400+20`）；到达主预算或墙钟提前 60s（`>=3m` 预算）触发收尾态，**`/hook/pre-tool` 与 `/call` 同步硬拦截新命令/探测**（仅放行黑板写回、只读核对与 `flags.txt`），并给 90s 宽限；正常 `agent_end` 若已调 `>=3` 次工具但图写回为 0，自动追加 1 轮强制落库回合；退场零写回时资产简报保留末轮文本兜底且不误导换面 | `opts.MaxTurns = toolBudgetCalls` + `Settlement` 收尾轮（隐藏 `Bash`）+ 墙钟安全兜底 + 末轮摘要兜底 |
| 大输出溢出 | `>24KB` 自动落盘 `.tool-results/`（上下文仅留头 600 + 尾 400 字符预览） | SDK `ToolOutputDir` 落 `cmd-output/` |
| 上下文压缩 | `session_before_compact` 调本地 `/checkpoint` 走确定性 `buildPiCheckpoint` | `compactionConfig` 摘要压缩 |
| 实时时间感知 | `tool_result` 在 `PostToolUse` 审计后追加 `⏱ 现在(UTC+8) HH:MM` | System Prompt 注入启动时间 |
| 思考强度透传 | `reasoning_effort=max` 通过 `--thinking xhigh` + `models.json` `thinkingLevelMap:{"xhigh":"max"}` 原生透传至上游；`pi_llm_proxy` 故障转移切备用 Profile 时自动对齐 `reasoning_effort` | Go `agent/provider.go` 直接透传 `ReasoningEffort` |
| 进程树防孤儿收割 | 宿主机模式默认双保险：① 注入唯一 `ARTEX_INTENT_TAG` 环境变量，退出/取消/超时扫 `/proc/<pid>/environ` 强杀脱离 PGID 的孤儿（Chromium/`@playwright/cli`/`nohup`）；② Linux 下自动启用 `systemd-run --user --scope`（默认 `MemoryMax=2G`、`TasksMax=512`，不可用时静默降级），退出时原子终止整棵 cgroup v2 进程树 | Go 协程内执行，工具调用独立上下文取消 |

## 5. 上下游依赖关系

- **上游**：`server/engine.go` (`runIntent`)、`agent/budget.go`、`agent/asset_brief.go`
- **下游**：`server/pi_llm_proxy.go`（LLM 上游代理）、`guard/` & `intercept/`（安全护栏）、`agent/tools.go` & `tools_insert.go`（黑板写回）

## 6. 核心实现映射

| 能力 | 源码位置 | 关键符号 |
|---|---|---|
| Worker 装配、预算接入与退出落盘 | `agent/worker.go` | `workerDefaultTmpl`, `renderIntentTask`, `Worker.execute`, `renderObjectiveTerminalHandoff` |
| Pi RPC 适配、UDS 桥接、预算收尾、防孤儿收割与检查点 | `agent/worker_pi.go`, `agent/intent_reap*.go` | `bterxPiBridgeJS`, `startPiBridgeServerWithSocket`, `executeWithPi`, `prepareHostPiCommand`, `reapTaggedProcesses`, `buildPiCheckpoint`, `buildPiEnv` |
| 轻量容器化隔离运行器与路径映射 | `agent/worker_container.go`, `docker/Dockerfile.worker`, `docker/uds-forwarder.mjs` | `WorkerContainerConfig`, `TaskContainerManager`, `containerPathMap` |
| 宿主机共享离线知识库与信息收集工具 | `agent/kb_index.go`, `agent/kb_browse.go`, `agent/recon_tools.go`, `agent/js_extract_sourcemap.go` | `BuildKnowledgeIndex`, `BrowseKnowledgeBase`, `NewReconProbeTool`, `NewJSExtractToolWithWorkDir` |
| 同源多别名非阻塞去重软提醒 | `agent/finding_dedup_hint.go` | `detectSameOriginFindingHint` |
| 工具调用预算与墙钟安全上限 | `agent/budget.go` | `MinToolBudget`(30), `MaxToolBudget`(600), `NormalizeToolBudget`, `IntentToolCallBudget`, `graceForToolBudget` |
| 同资产纯 PG 实时投影交接、防静默截断与换面提醒 | `agent/asset_brief.go` | `ProjectAssetBriefs`, `RenderProjectedAssetBriefs`, `SaveIntentExitSummary`, `listRunDirArtifacts`, `RenderAssetPivotDirective` |

## 7. 轻量容器化运行模式与内置工具箱

- **按任务轻量常驻容器（`ARTEX_WORKER_CONTAINER=1` 按需开启）**：
  - 每个任务懒启动 1 个共享只读镜像层的轻量容器（`--memory=1g --memory-swap=1g --cpus=1 --pids-limit=256 --cap-drop=ALL --security-opt=no-new-privileges`，硬禁止 `--network=host`），各意图通过 `docker exec -i` 跑 `pi --mode rpc`，任务清理或 `Server.Close()` 时统一回收。
  - **Unix Domain Socket 零端口桥接**：宿主机在短路径 `/tmp/bterx-uds/<hash>` 创建 Unix Socket 并挂载到容器 `/run/bterx-bridge`，容器内 `uds-forwarder.mjs` 复用本地环回端口转发至宿主机 Bridge 与 `pi_llm_proxy`，不向容器暴露任何宿主机 TCP 端口；Bridge 层自动执行 `/work <-> <hostTaskDir>` 双向路径映射，保证宿主机 `guard` 边界校验完全一致。
  - **只读共享低内存设计**：宿主机共享离线知识库（`/opt/knowledge/*`）与精简词典均以 `:ro` 只读共享挂载，不打进容器镜像；通用镜像不含 Chromium/Playwright。
- **混合渐进式工具披露与内置顺手工具（仅绑定 `worker`，遵守 `INV-001` / `INV-006` / `INV-008`）**：
  - 核心常驻工具：`recon_probe`（并发探活+指纹+TLS SAN 入库）、`js_extract`（10 类构建清单探测、业务优先队列、tRPC/跨包 `baseURL` 回填、`.js.map` SourceMap 还原与 `package_observations` 依赖版本提取）、`kb_query`（宿主机共享离线知识库秒级索引检索）、`list_asset_notes`（同资产历史避坑备注按需查阅）；
  - 扩展 SRC 与流量/身份工具（均折叠在 `bterx_tools_discover` / `bterx_tools_call` 5 个子域下，零常驻 Schema 膨胀，Pi 与 Norma 双路径均经 `PreToolUse`/`PostToolUse` 与 `ArtifactRegistry`）：`http_send`、`race_probe`、`ws_probe`、`mutator_list`/`mutator_test`、`identity_list`/`identity_diff`/`diff_identity`、`openapi_ingest`/`openapi_compare`、`graphql_grpc_ingest`/`graphql_bfla_matrix`、`coverage_audit`/`coverage_record`、`object_lease_acquire`/`object_lease_restore`、`project_memory_read`/`project_memory_save`；
  - **MITM 静默录包与条件化 SRC 上下文**：`traffic_capture` 默认关闭，开启后仅由宿主机静默注入代理环境完成平台录包，不再向 Worker 注入 `workerTrafficBlock` 提示词；SRC 密封身份/加签器/覆盖率提示由 `BuildWorkerSRCWorkbenchIndex` 按任务实际配置条件注入（未配置时 0 字符）。
  - 宿主机 `ArtifactRegistry` 拒绝 0 字节及自报类产物，强校验真实落盘 `artifact_id` 与 `traffic_id`。

## 8. 关联约束

- **关联不变量**：`INV-003`、`INV-004`、`INV-005`、`INV-006`、`INV-007`、`INV-008`、`INV-009`
