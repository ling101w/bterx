# BTERX 系统架构设计（当前实现）

> **权威性声明**：本文件严格描述当前基线（`design-v2.8`）的真实运行架构与源码落点；历史演进与取舍原因单独维护在 `design/decisions/` 与 `design/changes/` 中。

## 1. 整体架构图

```mermaid
flowchart TD
    User["用户 / WebUI (Next.js embedui · 身份与加签 · 资产导入/监控)"] --> API["HTTP Server & Manager<br/>server/server.go · server/src_workbench_api.go"]
    API --> Goals["目标拆解 Goals<br/>parse_scope_targets / batch_import_scope<br/>agent/goals.go"]
    Goals --> PG[("PostgreSQL 黑板 & SRC 台账<br/>探索图 · 资产 · 密封身份 · 覆盖率 · 脏对象 · 记忆 · 报告版本 · 监控")]

    API --> Engine["任务引擎 Engine<br/>server/engine.go · server/monitors.go"]
    Engine --> QGate{"Quiet Gate + 内存探针<br/>progress / budget / anomaly<br/>server/supervisor_probe.go"}
    QGate -->|状态跃迁 / 异常 / 闹钟| Planner["Planner（统一任务指挥官 · INV-001 零执行）<br/>agent/planner.go · planner_policy.go · planner_memo.go"]
    Planner -->|add_intent / steer / kill / escalate| Engine
    Planner -->|三段滚动备忘| Memo[("<taskDir>/PLANNER_MEMO.md")]
    Planner -->|核对 confirmed 证据 -> prove_goal| Engine
    Planner -. "后台冷图分批压缩(快模型)" .-> Compactor["冷图压缩 Compactor<br/>agent/compaction.go"]

    Engine -->|"claimNext (全并发无锁 + WAF冷却 + OOS过滤)"| Worker["Worker 执行池<br/>agent/worker.go"]
    Worker -->|默认原生模式| Pi["Pi RPC 子进程 + bterx-bridge.mjs<br/>agent/worker_pi.go"]
    Worker -. 回退模式 .-> Norma["内置 Norma 会话<br/>agent/worker.go"]

    Pi -->|本地 HTTP /llm/*| PiProxy["Go 本地 LLM Proxy<br/>共享 Profile max_concurrency 信号量 + 429退避 + 故障转移<br/>server/pi_llm_proxy.go · agent/request_limiter.go"]
    PiProxy --> LLM["上游 LLM API"]
    Planner --> LLM
    Compactor --> LLM

    Pi -->|PreToolUse / PostToolUse + 渐进式工具披露网关| Guard["Guard + 静态拦截/模型兜底审批/人工审批 + ToolDisclosureGateway<br/>guard/ · intercept/ · agent/tool_disclosure.go"]
    Guard --> Tools["核心黑板/JS-SourceMap/资产工具 + 6子域懒加载 SRC 工具<br/>agent/src_tools.go · http_send.go · openapi_ingest.go · graphql_grpc.go"]
    Tools --> PG
    Tools --> LocalFiles[("<taskDir>/i<id>/ (脚本产物 + .tool-results/ + .exit-summary.txt)")]
    Tools -. "宿主机共享只读知识库" .-> KB[("宿主机共享离线知识库<br/>cmd/kb-sync · KNOWLEDGE_INDEX.txt<br/>/system/knowledge · knowledge/learned/")]
    Tools -. "透明身份/加签注入 + 归档前脱敏" .-> MITM["MITM 流量录制 · 身份加签 Hook · WS/SSE 探测<br/>traffic/ · vault/"]
    API -. "14 源离线/在线资产摄取" .-> Conn["统一连接器层<br/>connectors/"]
    Engine -. "6 类运维告警 + 漏洞推送" .-> Notify["统一通知出站<br/>notify/ · server/notifier.go"]

    PG -. "≥6新confirmed事实 & 10m冷却" .-> Dreamer["正向拼图官 Dreamer（0工具只读）<br/>跨资产串联 · 子域迁移 · 链缺口诊断<br/>server/dreamer.go · agent/dreamer.go"]
    Dreamer -. "原文引用校验 -> dreamer_advice" .-> Engine

    PG -. "连续≥3条意图无漏洞/突破原语" .-> Challenger["停滞盲点破局官 Challenger<br/>peek_intent_evidence -> supersede_fact / 正交破局<br/>server/challenger.go · agent/challenger.go"]
    Challenger -. "淘汰毒Fact + 新开正交意图" .-> PG

    PG -. "report_finding 触发" .-> Downstream["Reporter / Retester + 7模式纯Go验真器 + 独立PoC/Markdown报告<br/>evidence/{verifier,race_probe}.go · report/"]
    Downstream -. "confirmed 动态脱敏沉淀" .-> KB
```

## 2. 主循环时序图

```mermaid
sequenceDiagram
    participant U as 用户 / API
    participant G as Goals (agent/goals.go)
    participant E as Engine (server/engine.go)
    participant P as Planner (agent/planner.go)
    participant W as Worker (agent/worker_pi.go)
    participant DB as PG 黑板 & 任务目录

    U->>G: 创建任务（描述 + 目标 + 约束）
    G->>DB: 解析范围并导入资产、约束与验收目标
    E->>P: 预取全局态势摘要 graph_overview + 末尾附 PLANNER_MEMO.md（Nonce 围栏包裹）
    P->>DB: add_intent(自定 tool_budget 30~600, asset_ids, coverage_key)
    P-->>DB: 回复末尾 <planner_memo> 更新三段滚动备忘

    E->>W: 派发 Worker（工具预算主控 + PG 实时投影交接(剔除 retracted/superseded) + 同资产换面提醒）
    loop 工具调用主循环
        W->>E: 调用前输出 1 句进展摘要 -> 更新探针 last_progress_note
        W->>W: PreToolUse 护栏 -> 执行 -> PostToolUse 审计与时间戳
        W->>DB: 实时写回 insert_assets / record_fact / report_finding
    end
    W->>DB: 轮末零写回时留 .exit-summary.txt 兜底（PG 为唯一交接真相，不写静态 briefs/）

    P->>DB: 逐字核对目标硬指标与 confirmed 证据 -> prove_goal
    alt 全部目标达成
        P->>E: 正式结案 completePlannerTask
    else 仍有未达成目标
        P->>DB: 继续派发正交高价值意图或调 get_worker_trace 复盘
    end
```

## 3. 意图节点状态机（`exploration_nodes` · `kind='intent'`）

```mermaid
stateDiagram-v2
    [*] --> open: add_intent / 单目标开路种子
    open --> running: Engine.claimNext 领取
    running --> done: 正常完成 / 产出结论收口
    running --> exhausted: 达 tool_budget 预算或墙钟上限未完结
    running --> stopped: Planner kill_work（留墓碑）或取消
    running --> blocked: 审批阻塞 / 硬阻塞
    running --> open: 暂停恢复 / 强模型原地 escalate_work / 重启未产出孤儿回退
    running --> done: ReconcileZombieIntents 检测到已产出结论的孤儿
    exhausted --> open: ReopenIntent
    stopped --> open: ReopenIntent
    blocked --> open: ReopenIntent
    open --> paused: 人工或协调者连续失败暂停
    paused --> open: 恢复任务
    open --> deleted: 逻辑删除（记 delete_reason）
```

## 4. 核心源码地图

| 目录 / 文件 | 核心职责 | 关键入口符号 |
|---|---|---|
| `cmd/artex/` | 程序入口与版本注入（编译须携带 `-tags embedui`） | `main` |
| `server/server.go` | HTTP 路由、启动恢复、重启孤儿智能对账、停机优雅排空 | `New`, `Close`, `restoreTaskRuntimes` |
| `server/logsink.go`, `server/broadcast.go` | 实时日志与事件订阅广播（锁内同步关闭 + `StopDB` 2s 排空与可重绑） | `logSinkT.SetDB`, `logSinkT.StopDB`, `broadcaster` |
| `server/engine.go`, `server/engine_timeout.go` | 任务主循环、全并发无锁领取（仅保留 WAF 冷却与 OOS 域名过滤）、纠偏/升档/止损、僵尸回收、动态续时原子硬顶 | `Run`, `StopAll`, `plannerLoop`, `workerLoop`, `claimNext`, `resolveIntentHosts`, `SteerWorkByPlanner`, `EscalateWork`, `ReconcileZombieIntents` |
| `server/supervisor_probe.go` | 零成本内存探针（实时追踪步数/预算/进展/近 5 步动作脉搏 `recent_steps`/异常）、WAF 冷却、无进展复查闹钟 | `intentTelemetry.observeWithSignals`, `RunningIntentTelemetryForPlanner` |
| `agent/request_limiter.go`, `server/pi_llm_proxy.go` | 跨 Go Agent 与 Pi Worker 统一 Profile 级 `max_concurrency` 信号量 + RPS/RPM 限流、429 冷却退避与故障转移 | `RequestLimiter.Configure`, `RequestLimiter.Acquire`, `piLLMProxy.acquireSlot` |
| `agent/compaction.go`, `server/task_llm.go` | 冷图后台快模型分批压缩（单轮 ≤6 块、单块 90s 超时、满载未变历史 Digest 冻结防涟漪错位） | `Compactor`, `partitionSealedDigests`, `fastFallbackProvider` |
| `server/dreamer.go`, `agent/dreamer.go`, `server/challenger.go`, `agent/challenger.go` | **一正一反互补双后台**：`Dreamer`（≥6 新事实 & 10m 冷却，0 工具单轮只读，专注跨资产串联/跨子域迁移/高危链缺口，逐条原文引用校验）；`Challenger`（主触发 `barren_streak ≥ 3` 或兜底 `findingsless_trailing ≥ 12` 配独立 `≥10` 结案冷却；快照含在跑前沿/墓碑/人工提示/备忘及近 2 条停滞意图精简一手证据，宿主机越界硬拦截 `isChallengerScopeEscape`，未淘汰毒 Fact 限开 1 条 `priority=6` 单，写库分离 10s 独立提交窗并联动父取消） | `maybeTriggerDreamer`, `Dreamer.Reflect`, `maybeTriggerChallenger`, `Challenger.Run`, `isChallengerScopeEscape`, `ComputeBarrenStreak` |
| `server/target_liveness.go`, `agent/cancelcause.go` | 死目标自动暂停闸门（连续 `≥4` 条零发现结案意图且跨度 `≥30m` 全为纯目标基础设施不可达且无代理故障/在跑推进时，自动暂停 `paused_by_target_unreachable` 并阻断 Challenger） | `evaluateDeadTargetStreak`, `maybePauseOnDeadTarget`, `AbortPausedByTargetUnreachable` |
| `db/migrations.go`, `db/tools.go`, `db/config.go`, `server/orchestration.go`, `server/assembly.go` | **代码即真相（Code as Source of Truth）**：未定制的系统 Prompt（`updated_by='system'`）与系统工具（`tools.user_customized=false`）开机直接由代码幂等同步并自动清理已退役工具，人工 UI 定制（`updated_by='ui'` / `user_customized=true`）100% 保留；保留 `pg_advisory_xact_lock` 事务迁移底座 | `SyncSystemPrompt`, `SyncSystemTool`, `PruneRetiredSystemTools`, `DB.RunOnceMigration`, `seedOrchestrationTools` |
| `agent/goals.go` | 目标拆解与范围导入小工具（`parse_scope_targets` / `batch_import_scope`） | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| `agent/planner.go`, `agent/planner_policy.go`, `agent/planner_memo.go`, `agent/working_doc.go`, `db/working_doc.go` | Planner 提示词（≤2,200 字符）、工具白名单、硬规则 Hook、三段滚动备忘与 `PARKED:` 唤醒，以及 Phase 1 可选独立结构化工作文档（`ARTEX_WORKING_DOC=1` 单工具 `update_working_doc`、正交 `Status`/`Validity`、三层容量渲染、GIN 失效传播与 `ARTEX_PLANNER_COLD_HANDOFF_EVERY` 2×2 实验基建） | `plannerDefaultTmpl`, `plannerToolNames`, `PersistPlannerMemoFromReply`, `RenderWorkingDocumentContext`, `PatchWorkingDocument`, `coldHandoffOverview` |
| `agent/commander.go` | 全局态势分层视图、跨资产线索抽取、墓碑汇总、防幻觉写门禁 | `buildLayeredChainView`, `extractCrossAssetClues`, `classifyFactInitialState` |
| `agent/worker.go`, `agent/worker_pi.go`, `agent/intent_reap*.go`, `agent/worker_container.go`, `agent/budget.go` | Worker 双运行时、宿主机意图级 `ARTEX_INTENT_TAG` 防孤儿收割与 Linux `systemd --user --scope` cgroup v2 内存/进程树隔离、可选每任务轻量容器与 UDS 桥接、路径映射、工具次数预算主控与压缩检查点 | `Worker.execute`, `executeWithPi`, `prepareHostPiCommand`, `reapTaggedProcesses`, `TaskContainerManager`, `startPiBridgeServerWithSocket`, `IntentToolCallBudget` |
| `agent/recon_tools.go`, `agent/js_extract_sourcemap.go`, `cmd/kb-sync/`, `agent/kb_index.go`, `agent/kb_browse.go`, `agent/kb_distill.go` | 宿主机共享离线知识库（`cmd/kb-sync` 稀疏同步 16,628 篇、`KNOWLEDGE_INDEX.txt` mtime 毫秒缓存、`/system/knowledge` 只读浏览页、`confirmed` 漏洞自动脱敏沉淀机理卡至 `knowledge/learned/`）、批量指纹探活与 JS 构建清单/SourceMap 还原及依赖版本提取 | `BuildKnowledgeIndex`, `BrowseKnowledgeBase`, `ReadKnowledgeDoc`, `DistillFindingMechanismCard`, `NewReconProbeTool`, `NewJSExtractToolWithWorkDir` |
| `agent/tool_disclosure.go`, `agent/src_tools.go`, `agent/http_send.go`, `agent/openapi_ingest.go`, `agent/graphql_grpc.go`, `agent/refusal_guard.go` | 混合渐进式工具披露网关（`bterx_tools_discover`/`bterx_tools_call`，5 个 SRC 子域，含全套 `INV-006` 护栏）、托管单步发包（UTF-8 边界安全截断）、OpenAPI 影子 API 差分、GraphQL/gRPC BFLA 矩阵与 LLM 拒答单次澄清状态机 | `NewToolDisclosureGateway`, `PartitionToolsForDisclosure`, `NewWorkerSRCTools`, `ExecuteManagedHTTPSend`, `CompareOpenAPIWithTraffic`, `BuildGraphQLGRPCBFLAMatrix`, `RefusalAuditGuard` |
| `vault/` | AES-256-GCM 密封多身份保险箱（Cookie 域/路径/过期匹配 + RFC 6238 TOTP）、零 LLM 确定性凭据桥接（`save_material` 自动密封入 `task_identities`）、声明式 + 纯 Go `goja` 沙箱动态加签器、401/403 单飞自动重登（已接入 `http_send`） | `LoadOrCreateKeyring`, `SessionJar`, `ExtractSessionFromCredentialText`, `RequestMutator`, `ReauthTracker`, `ExecuteLoginRecipe` |
| `connectors/` | 14 个统一多源连接器清单（8 类文件导入 HAR/Burp XML/Caido/Postman/BBOT/BBRF/ReconFTW/Cloud Inventory + 6 类在线引擎 FOFA/Quake/Shodan/ZoomEye/GitHub/GitLab）与单飞幂等派发守卫 | `ListManifests`, `ParseFile`, `VerifyConnectivity`, `QueryOnline`, `DispatchGuard` |
| `server/finding_verifier.go`, `server/src_workbench_api.go`, `server/monitors.go` | 异步两段式漏洞筛查、30+ Co-Pilot SRC 工作台 API（含双向 SSE 焦点同步与脱敏诊断日志 `.tar.gz` 打包）、去噪差分持续 ASM 监控引擎 | `EnqueueFindingVerification`, `registerV28SRCWorkbenchRoutes`, `RunAssetMonitorOnce`, `ComputeDenoisedMonitorDiff` |
| `agent/asset_brief.go`, `agent/artifact_registry.go` | 同资产纯 PG 实时只读投影交接（不再落盘静态 `briefs/asset_<id>.md`，立即剔除 `retracted`/`superseded`，超预算显式返回 `body_delivered: false` 与未展开节点 ID，零写回仅留 `.exit-summary.txt`）与换面提醒、宿主机随机 Nonce 签发不可伪造 `artifact_id` 与 `traffic_id` 强校验（拦截 0 字节及自报产物） | `ProjectAssetBriefs`, `RenderProjectedAssetBriefs`, `SaveIntentExitSummary`, `RenderAssetPivotDirective`, `ArtifactRegistry.Register`, `ArtifactRegistry.VerifyIDs` |
| `agent/capture.go`, `agent/data_envelope.go` | 信号感知型活动摘要、单消息随机 Nonce 防注入围栏 | `smartToolSummary`, `newDataEnvelope` |
| `agent/tools.go`, `agent/tools_insert.go`, `agent/finding_dedup_hint.go` | 黑板与资产工具集、`get_worker_trace` 执行轨迹钻取、同源漏洞非阻塞软提醒 | `graphOverviewData`, `addIntent`, `addFinding`, `detectSameOriginFindingHint`, `insertAssets` |
| `evidence/verifier.go`, `evidence/race_probe.go` | 7 模式纯 Go 确定性验真器、真并发竞态探测（末字节屏障 / HTTP/2 单连接屏障 + Body SHA-256 聚类） | `Verifier.Verify`, `RunRaceProbe` |
| `traffic/` | MITM 录包与归档前脱敏、透明 `X-Bterx-Identity`/`X-Bterx-Mutator` 注入 Hook、去噪 JSON 结构多身份差分、WebSocket/SSE 帧与断线重放探测 | `SetProxyTransformHook`, `CompareJSONStructurally`, `RunActiveIdentityDiff`, `ProbeProtocolStream` |
| `report/` | 基础 Markdown 漏洞汇总报告与报告拼装导出 | `BuildTaskReport`, `BuildFindingsReport` |
| `notify/`, `server/notifier.go`, `db/notification*.go` | 飞书 Card JSON 2.0 漏洞推送、暂停任务静音、已推漏洞不重推去重，以及高信噪比运维告警（默认排除审批等待、单节点冷却、代理自动切换与短时自愈限流；仅对代理重连耗尽、模型额度/鉴权失效或无备用持续熔断、协调者暂停、任务终态与监控变更按 30m 冷却出站） | `BuildFeishuCard`, `IsDefaultOperationalEvent`, `SkipPausedTaskDeliveries`, `EnqueueOperationalNotifyWithCooldown` |
| `guard/`, `intercept/` | 目录与目标范围守卫、静态拦截规则引擎、模型兜底审批（`intercept/jev` + Shell/Python/Sed 零执行 AST 脚本源码快照，含内联 Python 静态写入/补丁还原 `static_python_write.go`）、人工审批队列（审批期间冻结 Worker 墙钟）与待审批通知回调 | `Guard`, `Interceptor`, `BuildReviewInput`, `generatedPythonScriptWrites`, `SetOnPending`, `ObserveApprovalWait` |
| `db/` | PostgreSQL 表结构与探索图/资产/流量/配置及 8 张 v2.8 SRC 关系表（身份、加签器、覆盖率、阻塞项、对象租约、长期记忆、监控） | `db/schema.sql`, `db/src_modules.go`, `ExplorationStore`, `AssetStore` |
| `web/src/` | Next.js 嵌入式 WebUI：任务详情去嵌套拆壳重构（顶栏独立「身份与加签」Tab、`测试资产` 内置「资产列表 / 导入与接口 / 持续监控」、总览折叠「测试偏好」与条件浮现「接口契约实测进度」、报告页 `uncleaned > 0` 条件提醒条、兼容旧 `?tab=src-workbench` 自动跳转、双向 SSE 增量刷新与脱敏日志导出）、漏洞文件夹折叠与漏洞详情页、离线知识库浏览页 `/system/knowledge` | `IdentitiesTab`, `AssetsImportPanel`, `AssetsMonitorPanel`, `KnowledgeBasePage`, `srcWorkbenchApi` |
