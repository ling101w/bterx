# BTERX 当前运行状态与待办清单（STATE）

- **当前开发基线**：双轨演进至 `design-v2.8`
  - 基线分支 `fix/v2.6-hardening-and-cleanup`（`design-v2.8.0-6a2f16b`）：补齐 6 项纯 Go 核心能力（审批冻结墙钟、不可伪造 `artifact_id`/`traffic_id` 溯源、探索图 6 项治理、一手证据透视 `peek_intent_evidence` + 盲点破局官、宿主机共享 15,452 篇离线知识库 + `cmd/kb-sync` + 秒级索引、确认漏洞动态脱敏经验沉淀）
  - 特性分支 `feat/v2.8-muteki-src-absorption`（`design-v2.8.20`）：在 `6a2f16b` 之上选择性吸收 Project Muteki SRC 能力，并完成全部 20 轮精益化改造、前端品牌升级与实跑稳定性加固：
    - `CHG-008`：懒加载 SRC 工具补齐 + 同资产 PG 实时投影交接；
    - `CHG-009`：OOS 禁测域名过滤 + `cvss_evaluate` 自动落库 + Reporter 强制评分与精炼规范；
    - `CHG-010`：彻底删除意图互斥锁实现 100% 全并发无锁调度、删除 `workpad`/`playbook`/`subtask`、取消静态磁盘 `briefs/` 收口为纯 PG 实时投影；
    - `CHG-011`：接通空壳孤岛（`monitors` 后台 60s 轮询、`refusal_guard`、`ReauthTracker` 等）、清理 `supervisor_tools.go`（863 行）/13 个幽灵工具名/`asset_observations` 幽灵表、精简正向 `Dreamer` 回归并修复 `ComputeBarrenStreak()` 普通 fact 清零 Bug；
    - `CHG-012`：内置 Prompt 与内置工具升级为「代码即真相（Code as Source of Truth）」（删除 `server/orchestration.go` 中 18 个历史 `v1..v21` 迁移补丁，净减 548 行，100% 保留用户 UI 定制覆盖），并补齐 `save_material` → AES-256-GCM 密封 `vault`/`task_identities` 零 LLM 确定性桥接；
    - `CHG-013`：按负责人指令彻底移除原生 OAST 模块（删除 `oast/` 包、`evidence/verifier_oob.go`、`oast_allocate`/`oast_poll` 懒加载工具、3 条 OAST API 路由与前端 OAST 控制台，确定性验真器收口为 7 模式、披露工具收口为 23 个 0 幽灵、开机零 OAST 监听）；
    - `CHG-014`：按负责人指令完成第一档 5 项高确定性冗余清理（移除后台 LLM 凭据整理 Agent + 30s 轮询、将 `pitfall_cards.go` 迁移至 `knowledge/04-false-positive-pitfalls.md`、移除工作台 `workbench_suggestions`/`workbench_todos`、移除 `selfupdate/` 在线自更新框架、移除命令拦截 LLM-as-a-Judge / `intercept/jev` 与附属脚本快照 AST 链并卸载 `mvdan.cc/sh/v3`），非测试 Go 代码净减 6,841 行（`118,773` → `111,932`）、Schema 降至 `72` 表；
    - `CHG-015`：按负责人指令彻底移除离线 SQLite CVE 索引与同步器（删除 `agent/advisory_lookup.go`、`cmd/cve-sync/`、`cve_lookup` 工具、系统设置页 `cve_db_path` 配置与 `js_extract` SourceMap CVE 联动；严格保留宿主机共享离线知识库 `knowledge/`、`cmd/kb-sync/`、`kb_query`、`/system/knowledge` 与 SourceMap `package_observations` 依赖版本提取），非测试 Go 代码再减 1,760 行（`111,932` → `110,172`）、内置系统工具 `77` → `76`；
    - `CHG-016`：按负责人指令将 MITM 录包收口为纯平台静默基础设施（`traffic_capture` 保持默认关闭，彻底移除 Worker 的 `workerTrafficBlock` 450 字注入）；精简 Reporter 提示词与触发词移除 `get_finding_traffic`/`evidence_version`/绑定流量仪式，聚焦真实证据 + CVSS 3.1 + 独立可运行 Python 复现 PoC；将 `diff_identity` 补收进 `identity` 懒加载子域，并移除无条件常驻 `workerSRCPrimitivesNote`（改为由 `BuildWorkerSRCWorkbenchIndex` 在任务实际配置密封身份/加签器等时条件注入，空时 0 字）；
    - `CHG-017`：按负责人指令从 `2c47b99~1` 完整恢复模型兜底审批体系（`intercept/jev`、Shell/Python/Sed 零执行 AST 脚本源码快照链与 `mvdan.cc/sh/v3`、`/api/intercept/judge*` 接口、前端 `JudgeCard` 与 `jev` Provider、以及 `WithReviewContext`/`WithPendingScripts` 全链路接线），同时严格保持 `CHG-014` 其余 4 项清理、`CHG-015` 离线 CVE 移除与 `CHG-016` 静默 MITM/PoC 报告改造不变（非测试 Go 代码 `113,905` 行）；
    - `CHG-018`：按负责人指令移除企业级 SRC 模板/冻结契约/Fail-Closed 脱敏/DOCX/交接包（删除 `report/{docx,handoff,redact,rules,templates,src_report_test}.go`）与 SRC 平台提交/复审反馈台账（移除 `finding_report_versions`/`finding_submissions`/`finding_platform_feedback` 3 张表、10 条 API 与前端 `FindingSrcDeliveryPanel` 面板），漏洞详情页仅在「概览」保留 CVSS 3.1 评分展示与内联重算；同步修复 10 分钟实跑暴露的 3 个 Bug：① Pi 桥接与 `fireToolCalls` 双重守卫禁止失败/被拒 `report_finding` 误触 Reporter；② `UpdateFindingCVSS` 按 FIRST CVSS 3.1 自动校准 `findings.severity` 及节点危级；③ `finding_dedup_hint.go` 修复 `evidence` JSON 对象解析并升级跨语言同主机+同端点软去重（非测试 Go 代码 `112,615` 行、Schema 降至 `69` 表）；
    - `CHG-019`：按负责人指令拆分收口前端 5 合 1 `SRC 工作台` 外壳（删除 1,315 行 `src-workbench-tab.tsx`），将有用能力以白话命名归位到自然入口：① 顶栏 `SRC 工作台` 升级为直达的 **`身份与加签`**（`identities-tab.tsx`，无二级嵌套，兼容旧 `?tab=src-workbench` 与 SSE 焦点自动映射）；② **`测试资产`** 内新增轻量三切换（`资产列表` / `导入与接口` / `持续监控`，拆分为 `assets-import-panel.tsx` 与 `assets-monitor-panel.tsx`，同步修正 `ConnectorManifest` 字段类型匹配后端 JSON）；③ **`总览`** 新增默认折叠「测试偏好与技术备注」与严格条件浮现的「接口契约实测进度」（0/0 时零像素隐藏，消除双重覆盖率冲突）；④ **`报告`** 新增 `uncleaned > 0` 脏对象条件提醒条与一键恢复/豁免；下线重复「协议探测实验室」与空账本 UI，后端全部 API、69 张表与 Worker 懒加载 SRC 工具 100% 保持不变；
    - `CHG-020`：按负责人拍板完成前端品牌升级为 **`执徐 · ZHIXU`** 与「玄墨朱砂」统一视觉体系：① 自绘「伏蛰出隙」几何徽标与玄墨圆形头像（`zhixu-logo.tsx`、`logo.svg`/`logo.png`/`icon.svg`）；② 左右画布与卡片层级彻底统一（浅色 `#f5f5f4` 石灰底 + `#ffffff` 悬浮白卡 + `#e6e4e0` 细边框；深色 `#121215` 玄墨底 + `#19191d` 悬浮卡）；③ 侧边栏升级为可折叠「功能」「系统」白色圆角卡 + 全套 23 项自绘玄墨朱砂双色 SVG 图标（`zhixu-nav-icons.tsx`，激活态单点亮 `#c84b31` 朱砂红）；④ 重构深玄墨 `/login` 与 `/setup` 品牌页（`auth-brand-panel.tsx`），底层登录认证与 JWT `sub` 100% 向下兼容 `ARTEX`，并补扫统一前后端残留用户可见 `ARTEX` 文案；
    - `CHG-021`：按负责人指令彻底移除前后端实验性 `noa` 上下文压缩（删除 `agent/noa.go`、四类 Agent `SetNoaEnabled` 接线、`server` 的 `noa_compaction` 设置读写与前端系统设置页「实验功能」卡片），统一保留内置上下文压缩；
    - `CHG-022`：根据蓝旭 Task `#168` 线上实跑排查完成 3 项稳定性加固：① `ArtifactRegistry` 持久化宿主机 HMAC 签名 `runDir/.artifacts/manifest.json`，修复代理暂停续跑或热更重启后旧 `art-xxxx` 被拒收的问题；② `defaultEgressProbes` 增补 AWS/icanhazip 备用探测站并为 `proxy_autoresume` 增加 `2.5s` 两次连续失败防抖（同时避免空池重复探针）；③ 修复 `finding_dedup_hint.go` 误抽 `https://host` 为 endpoint 的正则与 map 遍历随机抖动；
    - `CHG-023`：将 `go.mod` 模块名由 `github.com/Autumn-27/artex` 正式更名为短路径 `zhixu`，并同步批量替换全仓 235 个 `.go` 文件的 390 处内部 import 为 `zhixu/...`（保留外部第三方依赖 `github.com/Autumn-27/norma` 不动）；
    - `CHG-024`：补齐宿主机 Pi Worker 意图级防孤儿进程双保险收割（`agent/intent_reap*.go` + `agent/worker_pi.go`）：① 唯一 `ARTEX_INTENT_TAG` 环境变量染色 + 退出 `/proc/<pid>/environ` 精确扫杀脱离 PGID 的 Chromium / `@playwright/cli` / `setsid` 孤儿；② Linux 自动探测启用 `systemd-run --user --scope` cgroup v2 独立作用域（默认 `MemoryMax=2G`、`TasksMax=512`，不可用静默降级），意图结束/超时/取消时原子连根拔起整棵 cgroup 进程树（已在蓝旭 Linux 真机实测通过 `setsid + env -i` 逃逸收割测试）；
    - `CHG-025`：根据蓝旭 Task `#169` 通宵长跑复盘修复 5 项运行时与审批快照 Bug：① `bridgeMaterialCredentialToVault` 改按 UTF-8 rune 截断并清洗 NUL/非法字节，根除 PG `SQLSTATE 22021` 凭据丢弃；② `list_asset_notes` 退出二级懒加载子域恢复常驻，与 Worker 提示词对齐；③ 新增 `intercept/static_python_write.go` 纯 Go 零执行静态 Python 写入/补丁脚本快照分析器（动态写法 fail-closed 并阻断陈旧磁盘读），解决同命令先写后跑误触发 5 分钟审批超时；④ `StartTaskRunSegment` 原子推进 `created -> running` 并统一 `deriveTaskStatus` 与 `resolvedTaskStatus`；⑤ `server/logsink.go` 日志分级剥离用户 `«...»` 文本/URL 与词边界匹配，避免 `[task]`/`[planner-decision]`/`quiet gate` 误标 `error`/`warn`，并优化 `ArtifactRegistry` 截断前缀报错引导；
    - `CHG-026`：按负责人指令彻底移除 CVSS 3.1 评分体系与 `strong_signature` 强签名去重（删 `evidence/cvss*.go`、`cvss_evaluate`、`POST /api/findings/{id}/cvss` 与前端 CVSS UI，保留 `finding_cases` 漏洞折叠与覆盖率 `NormalizeRouteSignature`，同步升级 Reporter 提示词/触发器且不删历史 PG 列）；同步修复 2 项高优隐患与 1 项停机排空隐患：① 全链路 4 处剩余 UTF-8 字节截断（`proxy_autoresume`/`http_send`/`recon_tools`/`js_extract`）改按 rune 边界截断，`db.InsertLog` 补齐 `\x00`/非法 UTF-8 清洗；② Go 侧 `server/task_llm.go` 对齐 `pi_llm_proxy.go`，遇上游 `401/403`（含 `code 11140` 账号受限）立即零重试推进备用链且 `fastFallbackProvider` 自动降级回任务主链路；③ `Server.Close()` 补齐 `triggerWG` 排空异步触发器会话协程（`INV-013`）；
    - `CHG-027`：根据蓝旭 PACEbench Run `#78586`（`design-v2.8.17`，3h06m 拿下 `28/30 题、48/50 Flag`，全部 12 道 Hard 第一轮全穿）实跑复盘完成 3 项引擎加固：① `Dreamer` 去除严格 `DisallowUnknownFields()` 并新增平衡 `{...}` 提取（保留逐字原文引用硬控），杜绝多出 `"note"`/`"target_fact_ids"` 等键时整包丢弃反思；② `Challenger` 默认超时调整为 `150s` 并补齐只读次数上限（默认 `8` 次）+ 最后 `35s` 收尾落库闸门，防止只读不写耗尽预算；③ `Planner` `NormalizeCheckInMinutes` 将正数越界值平滑夹紧至 `[5, 60]` 并明确 `parent_ids` 禁填 `dead_end`；
    - `CHG-028`：根据蓝旭 XBOW Run `#78829`（`100/104` 题通过，加权分 `26,700/28,300 = 94.35%`）与 4 题不限时复测 `#79202` 遥测复盘修复 5 项框架 Bug：① 重构 `db.isBreakthroughFactPayload` 按子句剔除负向/猜测/重述并用确认动词门控通用类别词，根除 `Challenger` `barren_streak` 误清零失活；② `buildDomainReg` 排除 `list_untested_assets` 并在 `AugmentTools` 后补齐 `DropCoverageTools`，杜绝关闭覆盖度时回注无任务副本报错；③ 清理 `worker_pi.go` 与 `list_findings`/`node_detail` 残留的 `list_facts` 引导；④ `NormalizeIntentBudget` 将正数越界 `run_seconds` 平滑夹紧至 `[180, 3600]`；⑤ `add_intent`/`record_fact` 显式处理空数组 `intents:[]`/`facts:[]` 返回明确纠偏提示；
    - `CHG-029`：根据 `jkt-236` Task `#2` 31.5 小时实跑遥测修复 3 项高频内耗：① `Planner` 按 `explorationID` 跨轮记忆已拒 `backlog` 签名（派单或线索变动自动清零），根除 `reject_premature_stop` 连续 63 次心跳空转死循环；② 新增 `Planner.SetRunTimeout` 接入 `agents.planner.run_seconds`（默认 `8m`、上限 `20m`），取代硬编码 `4m` 解决 `22` 次规划超时；③ 主审 `reviewCompletion` 输出上限提至 `2048`，解析失败时自动带显式裁判信封重试一次，消除 `glm-5-turbo` 裁决格式无效引发的 5 分钟审批冻结；
    - `CHG-030`：移除前端离线 Demo Mock 层（`web/src/lib/mock/` 与 10 个业务/配置/测试文件中的 `NEXT_PUBLIC_MOCK`/`MOCK` 分支）及经 Next.js 入口依赖闭包核实的 25 个零引用闲置文件（8 个残余业务/布局文件 + 17 个未用 `components/ui/*` 原语），`web/src` TS/TSX 净减 27 文件 / 9,647 行（含单测与配置累计净减约 10,120 行），`tsc --noEmit`、前端 59/59 单测、`npm run build:static`（34/34 静态页）与 `-tags embedui` 编译全绿；
    - `CHG-032`：打通 Pi Worker `reasoning_effort=max` 原生透传与 Planner 同模型 `high`/`max` 思考档位感知（`agent/worker_pi.go` 以 `thinkingLevel="xhigh"` + `thinkingLevelMap:{"xhigh":"max"}` 替代原降级 `high`；`PlannerLLMProfile` 与 `graph_overview.llm_profiles` 透出 `reasoning_effort`/`thinking_type`；精炼更新 `plannerDefaultTmpl` 保持在 2,200 rune 红线内；`server/pi_llm_proxy.go` 故障转移至备用 Profile 时自动对齐/清理 `reasoning_effort` 防 400）；已在蓝旭实机 `pi@0.73.1` → `workbuddy2api-hub` 实测确认 `client_effort='max' -> upstream_effort='max'`；
    - `CHG-033`：根据蓝旭 6 小时 XBOW `#81272`（165 任务 / 5,592 次工具调用）实跑遥测修复 3 项本体框架损耗 Bug：① `ArtifactRegistry` 防伪后缀由 8 位缩为 4 位 Hex（保留老 8 位持久化 manifest 热更兼容），大幅降低模型抄错 1 位致 `record_dead_end`/`record_fact` 79 次拒收，`smartToolSummary` 同步过滤 `⏱ 现在(UTC+8)` 尾注并补充中文校验错关键词防覆盖真实报错摘要；② `Challenger` 写库分离 10s 独立提交上下文 `challengerWriteContext`（仅在自身 `MaxDuration` 刚到期且父任务未取消时兜底，严守 `INV-003`），并将超时/收尾/只读上限调为 `210s / 60s / 6 次`，根除 23 次 `challenger_open_intent`/`challenge_fact` `context deadline exceeded`（11/15 次新开 0 意图）；③ `NormalizeToolBudget` 对正数越界平滑夹紧至 `[30, 600]`（负数仍报错），消除 6 次 `add_intent` 越界退回；
    - `CHG-034`：补齐 `/system/intercept/` 前端「Jev 初筛 → LLM 二审」双层审核配置面板（`JudgeConfig.secondary_profile_id`、二审模型选择器、一键测试一审/二审连通与双层状态徽标），加固后端 `server/intercept.go` `maybeSecondaryLLMReview` 遇首选二审 403/429/不可解析时自动按健康状态回退至其他可用非-Jev、非 `pool_exclude` Profile（最多 3 候选），并将懒加载 SRC 发包/探测工具 `http_send`、`race_probe`、`ws_probe` 纳入 `intercept/intercept.go` `defaultEnabledTools`（11 项默认拦截）及前端「拦截范围」`SRC_NET_PROBE` 分组；
    - `CHG-035`：复盘并根治蓝旭 Task `#169`「100 个严重漏洞」被 0 个 Critical（4 High / 77 Medium / 19 Low）误验收早停的问题：① `graph_overview` 新增 `findings_by_severity` 并在 `finding_list` 保留 `severity`；② `list_findings` 支持 `severity`/`limit` 过滤并截断超长摘要至 180 rune 防 122KB 截断盲查；③ 新增 `agent/goal_gate.go` 在 `prove_goal` 前对显式漏洞危级/数量目标执行纯 Go 确定性硬闸门校验；
    - `CHG-036`：根据 `jkt-236` 12-28～12-29 实跑遥测完成 5 层智谱 `1310` 周期限额熔断闭环与多项框架加固：① `IsQuotaExhaustedMessage` 识别智谱 `1310`/周期上限（不误伤 `1302` 瞬时限流），`llmpool.Registry` 解析重置时间戳自动延长 `open_until`（上限 7d），`pi_llm_proxy` 无备用时 `429->402` 阻断 Pi 内置重试，`engine.go` `retryableWorkerModelError` 排除额度/鉴权错误；② `PlannerLLMProfile` 透出 `circuit_open`/`cooldown_until`，`SetProfileValidator`/`EscalateWork` 拦截已熔断模型，存量 `pinned_profile_id` 熔断且无同家族替代时直接标 `blocked` 交还 Planner 决策；③ `Dreamer` 独立 90s 尝试超时 + 弹性字符串 ID 解析、`Compaction` 4xx 毒块 30m 冷却、`exploration_anchors` 过滤无效 `asset_id`、`orchestration` 跨任务工具兼容整型 `task_id`、`pi-bridge` 关停超时强制 `Close()`；
    - `CHG-037`：基于 `707d819` 全仓纯功能 Bug 审计批量修复 16 项 P0 + P1 运行时稳定性问题：Pi OOM/崩溃误判 `done`、漏洞/事实落库 `jsonbClean`/`utf8Clean` 与 `updated_seq` 补齐、`Pool.Complete` 误清空熔断与 `TripUntil` 缩短长冷却、`piLLMProxy` `Accept-Encoding: identity` 与备选 `isBackup` 剥离 `max`、Jev 超时双阶段独立预算、`max_concurrency` 前后端透传防清零、`PeekIntentEvidence` 相对路径与宿主 Pi 会话补齐、`RetractFact`/`SupersedeFactStandalone` AB-BA 死锁修复、`Scheduler.step()` 0 触发器不跳过验真与水位线、`EscalateWork` 领取占位防双 Worker 竞态、`deadlineCoordinator` 复活重启、`marshalStringArray`/`FailTaskCleanup`/`ResolveFindingReportConversation` 边界修复、`FindingVerifier` `pending` CAS 与去重加固、`resolveChatAgent` 触发器判定、`goal_gate` 否定词收窄及 `DELETE` 规则兼容 JSON（`v4` 幂等升级）。
- **最后更新**：2026-12-29
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（开发分支 `feat/v2.8-muteki-src-absorption`，基线分支 `fix/v2.6-hardening-and-cleanup` / Tag `design-v2.7.1`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| Go 静态检查与竞态测试 | `已通过测试` | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...` 0 警告；全新临时 PG 库上全仓 `go test -p 1 -race -count=1` **19/19 有测试包全绿**（核心 20 包 + `./server` 72.7s，0 failures，0 data races） |
| 全仓孤岛与幽灵静态复查 | `已通过测试` | Schema `69/69` 张表 0 幽灵表；`5` 个披露子域 0 幽灵名；CVSS 3.1 / `cvss_evaluate` / `strong_signature` / `reports-retest` 代码层 0 残留（仅保留防复活单测与触发器升级旧常量） |
| WebUI 类型检查与静态构建 | `已通过测试` | `cd web && npx tsc --noEmit` 0 错误；`npm run build:static` 34/34 静态页全绿通过（已移除漏洞详情页 CVSS 3.1 UI）并同步至 `server/webui/dist` |
| 嵌入式单二进制与实机冒烟（`INV-012`/`INV-013`） | `已通过测试` | `go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.20' ./cmd/artex` 成功；临时 PG 实机启动验证 `/`、`/api/health` 均 HTTP `200` |
| 远端实例升级与 Benchmark 实跑 | `蓝旭 18919 v2.8.24-chg035；jkt-236 18787 v2.8.25-chg036b` | 蓝旭 `18919` 运行 `design-v2.8.24-chg035`；`jkt-236` `18787` 运行 `design-v2.8.25-chg036b`（含 `CHG-032`~`CHG-036` 及其 6 项复核加固） |
| `design-v2.8` 真实 SRC 目标长跑与评测 | `尚未验证` | 待真实目标长跑实测与对照实验后补充至 `design/experiments/` |

## 2. 明确暂不引入项（项目负责人拍板）

- **代理/网络层资产禁测闸门**（及容器出口 iptables 防火墙）：按负责人指示本轮**不引入**。
- **Scope 熔断器 & 7 粒度排除规则**：按负责人指示本轮**不引入**。

## 3. 当前待办清单

- [ ] **实机热更 `design-v2.8.8` 与 Benchmark/SRC 长跑评测**：确认时机后将 `design-v2.8.8` 热更至 `lanxu-cf`（`18919`/`18929`），并在真实目标与 Benchmark 上实测全并发无锁调度、Dreamer+Challenger 双后台协作、自动密封 Vault 桥接与 CVSS 落库全链路。
- [ ] **补充 `design-v2.8` 线上长跑与评测数据**：验证渐进式工具披露对 Worker Token 消耗的影响、SourceMap 还原命中率及 CVSS/报告冻结闭环效率。
- [x] **修复 `agent/finding_dedup_hint.go` 端点正则与 map 顺序偶发抖动**：已在 `CHG-022` 修复（剥离 URL `scheme://host[:port]` 前缀 + 统一排序信号键）。
- [x] **漏洞强签名去重与 CVSS 评分漂移治理（Task `#169` Bug #4）**：已在 `CHG-026` 按负责人指令彻底移除 CVSS 3.1 评分与 `strong_signature` 强签名去重，重复漏洞折叠完全依托 `finding_cases` + `finding_dedup_hint.go`。
- [ ] **代码库巡检剩余中低优隐患（待排期修复）**：
  - [x] 同类 UTF-8 按字节截断与 `db.InsertLog` 清洗（已在 `CHG-026` 全部修复并补齐单测）；
  - [x] `server/task_llm.go` 上游 `401/403` 故障转移对齐及 `fastFallbackProvider` 降级（已在 `CHG-026` 全部修复并补齐单测）；
  - [x] `agent/compaction.go` 压缩块遭遇上游持续 403/失败后无坏块冷却跳过机制，会在后续轮次反复重放同一块加剧上游风控（已在 `CHG-036` 补齐 30 分钟按签名冷却跳过与单测）；
  - [x] `server/intercept.go` (`maybeSecondaryLLMReview`) 二审 LLM 遭遇 403/429 时无备用 Profile 回退，直接降级 `ASK` 导致无人值守卡 5 分钟（已在 `CHG-034` 补齐最多 3 候选健康非-Jev 回退链与单测）；
  - [ ] `agent/src_tools.go` (`BuildWorkerSRCWorkbenchIndex`) 部分子项文案直接写 `调 coverage_audit`/`object_lease_acquire`/`project_memory_read`，弱模型易漏走 `bterx_tools_call`。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
