# BTERX 当前运行状态与待办清单（STATE）

- **当前开发基线**：双轨演进至 `design-v2.8`
  - 基线分支 `fix/v2.6-hardening-and-cleanup`（`design-v2.8.0-6a2f16b`）：补齐 6 项纯 Go 核心能力（审批冻结墙钟、不可伪造 `artifact_id`/`traffic_id` 溯源、探索图 6 项治理、一手证据透视 `peek_intent_evidence` + 盲点破局官、宿主机共享 15,452 篇离线知识库 + `cmd/kb-sync` + 秒级索引、确认漏洞动态脱敏经验沉淀）
  - 特性分支 `feat/v2.8-muteki-src-absorption`（`design-v2.8.3`，PG 迁移标志 `src_planner_funnel_v21` / `planner_prompt_src_commander_v13` / `worker_prompt_compact_v9` / `reporter_prompt_inline_poc_v4` / `reporter_trigger_cvss_v2`）：在 `6a2f16b` 之上选择性吸收 Project Muteki SRC 能力，并完成 `CHG-008`（19 个懒加载 SRC 工具 + PG 实时投影交接）、`CHG-009`（OOS 禁测域名过滤 + `cvss_evaluate` 自动落库 + Reporter 精炼规范）与 `CHG-010`（第一阶段架构大瘦身，净删 4,573 行：彻底删除意图互斥锁 `host_lock`/`resource_key`/`lane` 实现全并发无锁调度、删除退役模块 `workpad`/`playbook`/`subtask`、移除定时后台 `Dreamer` 并将其跨资产拼图并入按需 `Challenger`、取消磁盘 `briefs/asset_<id>.md` 收口为纯 PG 实时投影）
- **最后更新**：2026-12-24
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（开发分支 `feat/v2.8-muteki-src-absorption`，基线分支 `fix/v2.6-hardening-and-cleanup` / Tag `design-v2.7.1`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| Go 静态检查与竞态测试 | `已通过测试` | `go vet ./...` 0 警告；全新 PG 库 `bterx_v283_slim_test` 上全仓 `go test -p 1 -race -count=1 ./...` 23/23 有测试包全绿（`agent` 24.3s、`db` 20.8s、`server` 88.7s、`traffic` 8.5s、`evidence` 5.3s，0 failures，0 data races） |
| WebUI 类型检查与静态构建 | `已通过测试` | `cd web && npx tsc --noEmit && npm run build:static` 35/35 静态页全绿通过（含 `/system/knowledge` 只读知识库浏览器与 `SrcWorkbenchTab`；`CHG-010` 未改动前端文件） |
| 嵌入式单二进制（`INV-012`） | `已通过测试` | `CGO_ENABLED=0 go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.3' -o /tmp/artex-v283-check ./cmd/artex` 编译成功（64M） |
| 本机 / 远端实例升级部署 | `预览实例待热更` | 蓝旭服务器（`lanxu-cf`）双入口运行中：主入口 `https://artex.nenuctf.pw`（`18919`）运行 `design-v2.8.0-6a2f16b`；预览实例 `18929` 当前运行 `290093e`（`CHG-008`~`CHG-010` 尚未热更至 `18929`，可在重跑公平 A/B 前一键热更） |
| `design-v2.8` 真实 SRC 目标长跑与评测 | `尚未验证` | 待真实目标长跑实测与对照实验后补充至 `design/experiments/` |

## 2. 明确暂不引入项（项目负责人拍板）

- **代理/网络层资产禁测闸门**（及容器出口 iptables 防火墙）：按负责人指示本轮**不引入**。
- **Scope 熔断器 & 7 粒度排除规则**：按负责人指示本轮**不引入**。

## 3. 当前待办清单

- [ ] **Phase 2 架构减法（待负责人拍板）**：① 将 `finding_cases`（5 张表）与 `retester` 统一收口至唯一 `Verifier`（同步精简 WebUI 对应页）；② 将 DB 内置 Prompt/工具绑定重构为“代码即真相（Code as Source of Truth）”，数据库仅存用户显式覆盖 diff，终结 `v1..v21` 历史迁移债。
- [ ] **合入与实机部署验证**：评审 `feat/v2.8-muteki-src-absorption` 后部署到测试/生产实例（或热更 `18929` 重跑 A/B），实测无锁全并发调度、Co-Pilot SRC 工作台、密封多身份 MITM 注入、OAST 外带回调与 DOCX/交接包全链路。
- [ ] **补充 `design-v2.8` 线上长跑与评测数据**：验证渐进式工具披露对 Worker Token 消耗的影响、SourceMap 还原命中率及 CVSS/报告冻结闭环效率。
- [ ] **离线 CVE 索引定时构建流水线**：定期通过 `agent.BuildAdvisoryIndex` 生成宿主机只读 `cve-index.db`。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
