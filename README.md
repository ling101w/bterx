# BTERX

当前版本为 `design-v2.6`（WebUI `2.6.0`，详见 [design/STATE.md](design/STATE.md)）：面向复杂 Web / 企业 SRC 场景的多 Agent 渗透测试与漏洞验证平台。核心架构采用统一任务指挥官 Planner（自主 `tool_budget` 预算、模型分级 `pinned_profile_id`、L1 分层链路视图与墓碑、`retract_fact` 追加式证据修订、受限动态续时 `extend_task_deadline`）、双运行时 Worker 执行池（默认原生 Pi RPC + Go 本地 LLM Proxy，支持 Norma 回退）、后台只读 Dreamer 跨资产合成，以及后置 Reporter / Retester + 纯 Go 确定性验真器（`evidence/verifier.go`）。

本仓库不包含生产数据库、任务报告、流量、模型密钥或已编译程序。上游代码及 AGPL-3.0 许可证保留；Go module 路径保留原值。

## 设计文档（Design Git · 唯一权威来源）

仓库内旧版 `docs/` 与外置 Python 扩展 `extensions/` 已在工程治理中清理归档，当前架构、约束与演进记录统一维护在 `design/`：

- [产品目标与边界（PRD）](design/PRD.md)
- [当前系统架构与源码地图（ARCHITECTURE）](design/ARCHITECTURE.md)
- [项目当前状态与待办清单（STATE）](design/STATE.md)
- [系统不变量清单（INVARIANTS）](design/INVARIANTS.md)
- [模块详细设计（Planner / Scheduler / Worker / Memory / Verification）](design/modules/)
- [架构决策与变更记录（ADR / CHG / EXP）](design/changes/)

## 协作方式

```mermaid
flowchart TD
    U[用户目标、范围和约束] --> G[目标拆解 Goals]
    G --> P[Planner / 统一任务指挥官]
    P -->|默认档或 pinned_profile_id 升档| Q[意图队列]
    Q --> W["Worker 执行池（默认 Pi RPC，按需查证）"]
    W --> J[规则和模型工具审查]
    J --> X[工具执行]
    X --> W
    W -->|写入口防幻觉门禁| D[(PostgreSQL 黑板：事实、资产、发现与执行记录)]
    W -. 按需 kb_query / list_asset_notes .-> D
    W -. 零成本探针去重异常唤醒 .-> P
    D -->|L1 chain_view + 墓碑 + 实时指标| P
    P -. 执行控制: steer_work / kill_work / escalate_work .-> W
    P -. 证据修订: retract_fact 保留理由与历史 .-> D
    D -. "≥6 新 confirmed 事实 & 10m 冷却" .-> DR[后台只读 Dreamer 合成]
    DR -. 严格原文引用提案 .-> P
    D -->|report_finding 优先入库| RP["Reporter / Retester + 纯 Go 确定性验真器"]
```

单任务内由 Planner 统筹规划与调度：
- **执行控制、证据修订与目标验收分离（`INV-001` / `INV-002`）**：`steer_work` / `kill_work` / `escalate_work` 仅管执行；`retract_fact` 只修订证据状态（`disputed`/`retracted`），追加不可覆盖的 `retraction_history` 理由与历史；`prove_goal` 仅基于本任务 `confirmed` 证据核对目标。
- **当前证据优先，默认关闭自动注入（`INV-008`）**：离线机理/避坑卡与本任务资产备注均仅为查证提示（非事实、非授权、非验收标准），默认不自动注入 Worker 系统提示词，统一由 `kb_query` / `list_asset_notes` 按需检索；跨项目读取需显式作用域权限。
- **事件幂等、终态保护与可靠启停（`INV-003` / `INV-010` / `INV-013` / `INV-014`）**：探针异常与运行事件幂等去重；任务进入终态后的迟到结果不覆盖终态；协调者连续失败耗尽重试后明确暂停（`paused_by_coordinator_failure`）；启动期一次性数据库迁移全部在单个 PostgreSQL 事务 + 咨询锁内原子提交或回滚。

## 当前实现的边界

程序会校验工具权限、记录归属、引用、版本、状态以及写入口的基本证据门槛（缺证据的高影响/`observed` 事实自动降级 `unverified`，支持协调者核查后 `retract_fact` 留痕修订状态），并提供下游确定性 PoC 验真器（`verify_poc`），但仍未覆盖全部复杂多步业务逻辑漏洞的全自动复现；`confirmed` 事实不等于已经过独立复测。完整 TMS、ALL/ANY 前置依赖、合成节点和独立 Linker Agent 仍是后续设计，不能当作已有能力。

## 快速构建与验证

需要 Go（版本以 `go.mod` 为准）、Node.js 22+ 和 PostgreSQL 16+。

```bash
# 1. 构建静态前端并嵌入 Go 二进制（必须携带 -tags embedui，见 INV-012）
cd web
npm ci
npm run build:static
cd ..
mkdir -p server/webui/dist
cp -a web/out/. server/webui/dist/
CGO_ENABLED=0 go build -trimpath -tags embedui \
  -ldflags='-s -w -X main.version=design-v2.6' \
  -o artex ./cmd/artex

# 2. 本地运行
cp config.example.json config.json
# 在本地 config.json 配置数据库；模型和权限在自己的部署中配置。
./start.sh

# 3. 静态检查与全量并发单测（需临时 PostgreSQL 数据库）
go vet ./...
ARTEX_PG_DSN="postgres://postgres:postgres@127.0.0.1:5432/bterx_test?sslmode=disable" \
  go test -p 1 -race -count=1 ./...
```

## 许可证

沿用上游 [GNU Affero General Public License v3](LICENSE)。前端和其依赖的许可证随原文件保留。
