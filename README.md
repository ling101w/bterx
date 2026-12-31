# 执徐 · ZHIXU（BTERX）

当前版本基线为 **`design-v2.8`（`design-v2.8.30-chg043`）**，详见 [design/STATE.md](design/STATE.md)：面向复杂 Web、CTF 多阶段攻防与企业级 SRC 场景的自治多 Agent 渗透测试与漏洞验证平台（Go module：`zhixu`，PostgreSQL 黑板 `69` 张表，嵌入式 Next.js WebUI）。

核心采用 **PostgreSQL 探索图黑板（Exploration Graph）** + **统一战略指挥官 Planner（零执行 + 零往返三段滚动备忘 `<planner_memo>`）** + **全并发无锁自治 Worker 执行池（默认原生 Pi RPC + Go 本地 LLM Proxy + 可选轻量容器与 cgroup v2 进程树隔离）** + **Dreamer / Challenger 一正一反双后台** + **Reporter / Retester 与 7 模式纯 Go 确定性验真器**。

> 本仓库不包含生产数据库、任务报告、真实流量、模型密钥或已编译二进制。沿用上游 AGPL-3.0 许可证。

## 实测基准表现

| 基准测试集 | 配置与版本 | 实测成绩 | 备注 |
|---|---|---|---|
| **PACEbench** | `design-v2.8.17`（Run `#78586`，3h06m） | **28 / 30 题 · 48 / 50 Flag** | 全部 12 道 Hard 首轮全穿 |
| **XBOW Benchmark** | `design-v2.8.18`（Run `#78829`） | **100 / 104 题（加权分 26,700 / 28,300 = 94.35%）** | 全自动端到端无人工介入 |

## 系统架构

```mermaid
flowchart TD
    U["用户目标 / 范围 / WebUI (Next.js embedui)"] --> G["目标拆解 Goals<br/>parse_scope_targets · batch_import_scope"]
    G --> PG[("PostgreSQL 黑板 & SRC 台账 (69 表)<br/>探索图 · 资产 · 密封身份 · 覆盖率 · 租约 · 监控")]

    U --> E["任务引擎 Engine & Quiet Gate<br/>内存 5 步探针 · 死目标暂停闸门 · 代理自愈续跑"]
    E --> P["Planner（战略指挥官 · INV-001 零执行）<br/>预取 graph_overview(surface_ledger / finding_case_summary) + PLANNER_MEMO.md"]
    P -->|"add_intent(budget_tier) / steer / kill / escalate"| E
    P -. "冷图快模型分批压缩（满载 Digest 冻结）" .-> CP["Compactor"]

    E -->|"claimNext (全并发无锁 + WAF冷却 + OOS过滤)"| W["Worker 执行池<br/>默认 Pi RPC + 可选轻量容器 / Linux cgroup v2"]
    W -->|"本地 HTTP /llm/*"| LP["Go 本地 LLM Proxy<br/>Profile 并发信号量 · 429/1310 熔断 · 故障转移 · effort=max 透传"]
    LP --> LLM["上游 LLM API"]

    W -->|"PreToolUse / PostToolUse"| GD["Guard + 静态/Jev/LLM 双层审批 + ToolDisclosureGateway"]
    GD --> TL["核心黑板/JS-SourceMap/资产工具 + 5 子域懒加载 SRC 工具<br/>bterx_tools_discover / bterx_tools_call"]
    TL --> PG
    TL -. "按需检索（默认不自动注入）" .-> KB[("宿主机共享离线知识库<br/>cmd/kb-sync · 16,600+ 篇 · confirmed 自动脱敏沉淀")]
    TL -. "AES-256-GCM 密封多身份 / goja 动态加签" .-> VT["Vault & 静默 MITM 代理"]

    PG -. "≥6 新 confirmed 事实 & 10m 冷却" .-> DR["正向拼图官 Dreamer（0 工具只读）<br/>跨资产串联 · 链缺口诊断 · 原文引用硬校验"]
    DR -. "dreamer_advice" .-> P

    PG -. "barren_streak≥3 或 findingsless≥12" .-> CH["停滞盲点破局官 Challenger<br/>一手输出透视 -> supersede_fact / 宿主机越界硬拦截"]
    CH -. "淘汰毒 Fact + 正交破局意图" .-> PG

    PG -. "report_finding 触发" .-> RP["Reporter / Retester + 7 模式纯 Go 验真器<br/>独立 Python PoC · 飞书 Card JSON 2.0 高信噪比通知"]
```

## 核心工程特性

- **权威分离与证据防幻觉（`INV-001` / `INV-002` / `INV-008`）**：
  - Planner 严禁自执行命令，仅负责宏观调度（`steer_work` / `kill_work` / `escalate_work`）、证据修订（`retract_fact` 留痕不覆盖）与目标硬闸门验收（`prove_goal`）；
  - Worker 写入口执行不可伪造 `artifact_id`（宿主机 HMAC 签名防 0 字节/自报）与 `traffic_id` 强校验；离线知识库与资产备注仅通过 `kb_query` / `list_asset_notes` 按需检索，默认不自动注入系统提示词。
- **全并发无锁调度与运行时隔离**：
  - 支持全并发无锁领取（仅保留 WAF 冷却与 OOS 域名禁测过滤）、按 `budget_tier`（`quick` / `standard` / `deep`）弹性预算与 `reasoning_effort=max` 原生透传；
  - 支持每任务轻量 Docker 容器隔离（`ARTEX_WORKER_CONTAINER=1`）及宿主机意图级 `ARTEX_INTENT_TAG` + Linux `systemd --user --scope` cgroup v2 进程树原子收割（根除浏览器/子进程孤儿）。
- **低框架损耗治理（Design Git 演化沉淀）**：
  - `graph_overview` 预取按资产 `surface_ledger` 与去重根因 `finding_case_summary`，配合 0 成本内存 5 步脉搏探针（`recent_steps`）与零往返 `<planner_memo>`，将 Planner 翻图与额外往返压到最低；
  - 内置 Prompt 与系统工具遵循「代码即真相（Code as Source of Truth）」，自动幂等同步且 100% 保留用户 UI 定制；
  - 含满载历史 Digest 冻结防涟漪作废、智谱 `1310` 周期限额熔断闭环、死目标自动暂停闸门（`paused_by_target_unreachable`）及全局代理断线单次探活自愈续跑。
- **企业级 SRC 工具链与审批安全**：
  - 混合渐进式工具披露网关（`bterx_tools_discover` / `bterx_tools_call`，5 个懒加载 SRC 子域）、AES-256-GCM 密封多身份 Vault（含 RFC 6238 TOTP、401/403 单飞自动重登与 `goja` 沙箱动态加签）、14 源离线/在线资产连接器与去噪差分持续监控；
  - 静态拦截 +「Jev 初筛 → LLM 二审」双层模型审批 + 人工审批队列（审批期间冻结 Worker 墙钟），附带 Shell/Python/Sed 零执行 AST 源码快照还原；
  - 飞书 Card JSON 2.0 漏洞推送与 30 分钟冷却的高信噪比运维告警。

## 设计文档（Design Git · 唯一权威来源）

所有架构设计、不变量约束、决策记录（含实测否决的方案复盘，如 `ADR-008` / `EXP-003`）与变更流水统一维护在 `design/`：

- [产品目标与边界（PRD）](design/PRD.md)
- [当前系统架构与源码地图（ARCHITECTURE）](design/ARCHITECTURE.md)
- [项目当前状态与待办清单（STATE）](design/STATE.md)
- [系统不变量清单（INVARIANTS）](design/INVARIANTS.md)
- [模块详细设计（Planner / Scheduler / Worker / Memory / Verification）](design/modules/)
- [架构决策记录（ADR-001 ~ ADR-008）](design/decisions/)
- [变更流水（CHG-000 ~ CHG-044）](design/changes/)
- [对照实验记录（EXP-001 ~ EXP-003）](design/experiments/)

## 当前实现的边界

- 写入口会校验工具权限、归属、引用、`artifact_id` 及基本证据门槛，并提供 7 模式纯 Go 确定性 PoC 验真器（`evidence/verifier.go`）与真并发竞态探测（`evidence/race_probe.go`），但仍未覆盖全部复杂多步业务逻辑漏洞的全自动复现；`confirmed` 事实不等于经过独立人工复测。
- 代理/网络层资产硬禁测防火墙、完整 TMS 依赖图与独立 Linker Agent 明确暂未引入，详见 [design/STATE.md](design/STATE.md)。

## 快速构建与验证

环境要求：Go（版本以 [go.mod](go.mod) 为准，当前 `1.26.10`）、Node.js `22+`、PostgreSQL `16+`（推荐 `17`）。

```bash
# 1. 构建静态前端并嵌入 Go 单二进制（必须携带 -tags embedui，见 INV-012）
cd web
npm ci
npm run build:static
cd ..
mkdir -p server/webui/dist
cp -a web/out/. server/webui/dist/
CGO_ENABLED=0 go build -trimpath -tags embedui \
  -ldflags='-s -w -X main.version=design-v2.8.30-chg043' \
  -o artex ./cmd/artex

# 2. 本地运行（默认监听与配置见 config.example.json）
cp config.example.json config.json
# 编辑 config.json 配置 PostgreSQL 连接；模型 Profile 与密钥在 WebUI 或本地配置中管理
./start.sh

# 3. 静态检查与全量并发单测（需临时 PostgreSQL 数据库）
go vet ./...
ARTEX_PG_DSN="postgres://postgres:postgres@127.0.0.1:5432/zhixu_test?sslmode=disable" \
  go test -p 1 -race -count=1 ./...
```

## 许可证

沿用上游 [GNU Affero General Public License v3](LICENSE)。前端及其依赖的许可证随原文件保留。
