# BTERX 系统架构设计（当前实现）

> **权威性声明**：本文件严格描述当前基线（`design-v2.8`）的真实运行架构与源码落点；历史演进与取舍原因单独维护在 `design/decisions/` 与 `design/changes/` 中。

## 1. 整体架构图

```mermaid
flowchart TD
    User["用户 / WebUI (Next.js embedui + Co-Pilot SRC 工作台)"] --> API["HTTP Server & Manager<br/>server/server.go · server/src_workbench_api.go"]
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

    Pi -->|PreToolUse / PostToolUse + 渐进式工具披露网关| Guard["Guard + Intercept/Judge + ToolDisclosureGateway<br/>guard/ · intercept/ · agent/tool_disclosure.go"]
    Guard --> Tools["核心黑板/JS-SourceMap/资产工具 + 6子域懒加载 SRC 工具<br/>agent/src_tools.go · http_send.go · openapi_ingest.go · graphql_grpc.go"]
    Tools --> PG
    Tools --> LocalFiles[("<taskDir>/i<id>/ (脚本产物 + .tool-results/ + .exit-summary.txt)")]
    Tools -. "宿主机共享只读知识库 / CVE" .-> KB[("宿主机共享离线知识库<br/>cmd/kb-sync · KNOWLEDGE_INDEX.txt<br/>/system/knowledge · knowledge/learned/")]
    Tools -. "透明身份/加签注入 + 归档前脱敏" .-> MITM["MITM 流量录制 · 身份加签 Hook · WS/SSE 探测<br/>traffic/ · vault/"]
    Tools -. "原生 HTTP/DNS 外带回调" .-> OAST["原生 OAST 管理器<br/>oast/oast.go"]
    API -. "14 源离线/在线资产摄取" .-> Conn["统一连接器层<br/>connectors/"]
    Engine -. "6 类运维告警 + 漏洞推送" .-> Notify["统一通知出站<br/>notify/ · server/notifier.go"]

    PG -. "≥6新confirmed事实 & 10m冷却" .-> Dreamer["正向拼图官 Dreamer（0工具只读）<br/>跨资产串联 · 子域迁移 · 链缺口诊断<br/>server/dreamer.go · agent/dreamer.go"]
    Dreamer -. "原文引用校验 -> dreamer_advice" .-> Engine

    PG -. "连续≥3条意图无漏洞/突破原语" .-> Challenger["停滞盲点破局官 Challenger<br/>peek_intent_evidence -> supersede_fact / 正交破局<br/>server/challenger.go · agent/challenger.go"]
    Challenger -. "淘汰毒Fact + 新开正交意图" .-> PG

    PG -. "report_finding 触发" .-> Downstream["Reporter / Retester + 8模式纯Go验真器 + CVSS/DOCX/Fail-Closed交付<br/>evidence/{verifier,cvss,race_probe}.go · report/"]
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
| `server/supervisor_probe.go` | 零成本内存探针（实时追踪步数/预算/进展/异常）、WAF 冷却、无进展复查闹钟 | `intentTelemetry.observeWithSignals`, `RunningIntentTelemetryForPlanner` |
| `agent/request_limiter.go`, `server/pi_llm_proxy.go` | 跨 Go Agent 与 Pi Worker 统一 Profile 级 `max_concurrency` 信号量 + RPS/RPM 限流、429 冷却退避与故障转移 | `RequestLimiter.Configure`, `RequestLimiter.Acquire`, `piLLMProxy.acquireSlot` |
| `agent/compaction.go`, `server/task_llm.go` | 冷图后台快模型分批压缩（单轮 ≤6 块、单块 90s 超时） | `Compactor`, `fastFallbackProvider` |
| `server/dreamer.go`, `agent/dreamer.go`, `server/challenger.go`, `agent/challenger.go` | **一正一反互补双后台**：`Dreamer`（≥6 新事实 & 10m 冷却，0 工具单轮只读，专注跨资产串联/跨子域迁移/高危链缺口，逐条原文引用校验）；`Challenger`（连续 ≥3 条意图无漏洞或突破原语触发，硬门禁先 `peek_intent_evidence` 翻一手 `.tool-results/` 再 `supersede_fact`/`challenge_fact` 并开 1~2 条正交破局意图） | `maybeTriggerDreamer`, `Dreamer.Reflect`, `maybeTriggerChallenger`, `Challenger.Run`, `ComputeBarrenStreak` |
| `db/migrations.go`, `db/tools.go`, `db/config.go`, `server/orchestration.go`, `server/assembly.go` | **代码即真相（Code as Source of Truth）**：未定制的系统 Prompt（`updated_by='system'`）与系统工具（`tools.user_customized=false`）开机直接由代码幂等同步并自动清理已退役工具，人工 UI 定制（`updated_by='ui'` / `user_customized=true`）100% 保留；保留 `pg_advisory_xact_lock` 事务迁移底座 | `SyncSystemPrompt`, `SyncSystemTool`, `PruneRetiredSystemTools`, `DB.RunOnceMigration`, `seedOrchestrationTools` |
| `agent/goals.go` | 目标拆解与范围导入小工具（`parse_scope_targets` / `batch_import_scope`） | `DecomposeGoalsWithProvider`, `parseScopeTargetsTool`, `batchImportScopeTool` |
| `agent/planner.go`, `agent/planner_policy.go`, `agent/planner_memo.go` | Planner 提示词（≤2,200 字符）、工具白名单、硬规则 Hook、三段滚动备忘与 `PARKED:` 唤醒 | `plannerDefaultTmpl`, `plannerToolNames`, `PersistPlannerMemoFromReply`, `MatchTaskParkedConditions` |
| `agent/commander.go` | 全局态势分层视图、跨资产线索抽取、墓碑汇总、防幻觉写门禁 | `buildLayeredChainView`, `extractCrossAssetClues`, `classifyFactInitialState` |
| `agent/worker.go`, `agent/worker_pi.go`, `agent/worker_container.go`, `agent/budget.go` | Worker 双运行时、可选每任务轻量容器与 UDS 桥接、路径映射、工具次数预算主控与压缩检查点 | `Worker.execute`, `executeWithPi`, `TaskContainerManager`, `startPiBridgeServerWithSocket`, `IntentToolCallBudget` |
| `agent/advisory_lookup.go`, `agent/recon_tools.go`, `agent/js_extract_sourcemap.go`, `cmd/kb-sync/`, `agent/kb_index.go`, `agent/kb_browse.go`, `agent/kb_distill.go` | 宿主机共享离线 CVE 与离线知识库（`cmd/kb-sync` 稀疏同步 16,628 篇、`KNOWLEDGE_INDEX.txt` mtime 毫秒缓存、`/system/knowledge` 只读浏览页、`confirmed` 漏洞自动脱敏沉淀机理卡至 `knowledge/learned/`）、批量指纹探活与 JS 构建清单/SourceMap 还原 | `NewCVELookupTool`, `BuildKnowledgeIndex`, `BrowseKnowledgeBase`, `ReadKnowledgeDoc`, `DistillFindingMechanismCard`, `NewJSExtractToolWithWorkDir` |
| `agent/tool_disclosure.go`, `agent/src_tools.go`, `agent/http_send.go`, `agent/openapi_ingest.go`, `agent/graphql_grpc.go`, `agent/refusal_guard.go` | 混合渐进式工具披露网关（`bterx_tools_discover`/`bterx_tools_call`，6 个 SRC 子域，含全套 `INV-006` 护栏）、托管单步发包、OpenAPI 影子 API 差分、GraphQL/gRPC BFLA 矩阵与 LLM 拒答单次澄清状态机 | `NewToolDisclosureGateway`, `PartitionToolsForDisclosure`, `NewWorkerSRCTools`, `ExecuteManagedHTTPSend`, `CompareOpenAPIWithTraffic`, `BuildGraphQLGRPCBFLAMatrix`, `RefusalAuditGuard` |
| `vault/` | AES-256-GCM 密封多身份保险箱（Cookie 域/路径/过期匹配 + RFC 6238 TOTP）、零 LLM 确定性凭据桥接（`save_material` 自动密封入 `task_identities`）、声明式 + 纯 Go `goja` 沙箱动态加签器、401/403 单飞自动重登（已接入 `http_send`） | `LoadOrCreateKeyring`, `SessionJar`, `ExtractSessionFromCredentialText`, `RequestMutator`, `ReauthTracker`, `ExecuteLoginRecipe` |
| `oast/` | 原生 Go OAST 外带回调管理器（开机按 `ARTEX_OAST_HTTP_ADDR`/`DNS_ADDR` 自动启动内嵌 HTTP/1.x + UDP DNS 监听器并注入 Verifier 第 8 模式 `oob_callback`、HMAC-SHA256 关联令牌、迟到回调标记） | `Manager`, `StartHTTP`, `StartDNS`, `Allocate`, `Poll` |
| `connectors/` | 14 个统一多源连接器清单（8 类文件导入 HAR/Burp XML/Caido/Postman/BBOT/BBRF/ReconFTW/Cloud Inventory + 6 类在线引擎 FOFA/Quake/Shodan/ZoomEye/GitHub/GitLab）与单飞幂等派发守卫 | `ListManifests`, `ParseFile`, `VerifyConnectivity`, `QueryOnline`, `DispatchGuard` |
| `server/finding_verifier.go`, `server/src_workbench_api.go`, `server/monitors.go` | 异步两段式漏洞筛查、30+ Co-Pilot SRC 工作台 API（含双向 SSE 焦点同步与脱敏诊断日志 `.tar.gz` 打包）、去噪差分持续 ASM 监控引擎 | `EnqueueFindingVerification`, `registerV28SRCWorkbenchRoutes`, `RunAssetMonitorOnce`, `ComputeDenoisedMonitorDiff` |
| `agent/asset_brief.go`, `agent/artifact_registry.go` | 同资产纯 PG 实时只读投影交接（不再落盘静态 `briefs/asset_<id>.md`，立即剔除 `retracted`/`superseded`，超预算显式返回 `body_delivered: false` 与未展开节点 ID，零写回仅留 `.exit-summary.txt`）与换面提醒、宿主机随机 Nonce 签发不可伪造 `artifact_id` 与 `traffic_id` 强校验（拦截 0 字节及自报产物） | `ProjectAssetBriefs`, `RenderProjectedAssetBriefs`, `SaveIntentExitSummary`, `RenderAssetPivotDirective`, `ArtifactRegistry.Register`, `ArtifactRegistry.VerifyIDs` |
| `agent/capture.go`, `agent/data_envelope.go` | 信号感知型活动摘要、单消息随机 Nonce 防注入围栏 | `smartToolSummary`, `newDataEnvelope` |
| `agent/tools.go`, `agent/tools_insert.go`, `agent/finding_dedup_hint.go` | 黑板与资产工具集、`get_worker_trace` 执行轨迹钻取、同源漏洞非阻塞软提醒 | `graphOverviewData`, `addIntent`, `addFinding`, `detectSameOriginFindingHint`, `insertAssets` |
| `evidence/verifier.go`, `evidence/verifier_oob.go`, `evidence/cvss.go`, `evidence/race_probe.go` | 8 模式纯 Go 确定性验真器（含 `oob_callback`）、FIRST CVSS 3.1 精确评分器（8 指标强制理由 + 置信度封顶）、真并发竞态探测（末字节屏障 / HTTP/2 单连接屏障 + Body SHA-256 聚类） | `Verifier.Verify`, `EvaluateCVSS31`, `EffectiveSeverityCap`, `RunRaceProbe` |
| `traffic/` | MITM 录包与归档前脱敏、透明 `X-Bterx-Identity`/`X-Bterx-Mutator` 注入 Hook、去噪 JSON 结构多身份差分、WebSocket/SSE 帧与断线重放探测 | `SetProxyTransformHook`, `CompareJSONStructurally`, `RunActiveIdentityDiff`, `ProbeProtocolStream` |
| `report/` | 报告冻结前领域证据契约检查、6 套国内外 SRC/赏金模板、Fail-Closed 认证与敏感词脱敏、纯 Go 原生 `.docx` / 一洞一 Word `.zip` / HAR 1.2 / Raw HTTP 与抗解压炸弹 `.tar.zst` 团队交接包 | `LintFindingForFreeze`, `RenderFindingTemplate`, `RedactReportFailClosed`, `BuildFindingDOCX`, `ExportHandoffArchive`, `ImportHandoffArchive` |
| `notify/`, `server/notifier.go` | 漏洞推送与 6 类运维事件告警（审批等待、协调者暂停、任务完成/超时、代理耗尽、监控变更）统一出站 | `EnqueueOperationalNotify`, `IsOperationalEvent` |
| `guard/`, `intercept/` | 目录与目标范围守卫、TOCTOU-safe (`O_NOFOLLOW` + `(dev,ino)`) 脚本读取、静态命令分析、模型 Judge 审查与待审批通知回调 | `Guard`, `Interceptor`, `SetOnPending` |
| `db/` | PostgreSQL 表结构与探索图/资产/流量/配置及 13 张 v2.8 SRC 关系表（身份、加签器、覆盖率、阻塞项、对象租约、长期记忆、报告版本、提交反馈、建议/待办、监控） | `db/schema.sql`, `db/src_modules.go`, `ExplorationStore`, `AssetStore` |
| `web/src/` | Next.js 嵌入式 WebUI：Co-Pilot SRC 协同工作台 Tab（双向 SSE 焦点同步、“正在看”胶囊、脱敏日志导出）、漏洞详情页 SRC 交付与评分面板、离线知识库浏览页 `/system/knowledge` | `SrcWorkbenchTab`, `FindingSrcDeliveryPanel`, `KnowledgeBasePage`, `srcWorkbenchApi` |
