# BTERX 当前运行状态与待办清单（STATE）

- **当前开发基线**：双轨演进至 `design-v2.8`
  - 基线分支 `fix/v2.6-hardening-and-cleanup`（`design-v2.8.0-6a2f16b`）：补齐 6 项纯 Go 核心能力（审批冻结墙钟、不可伪造 `artifact_id`/`traffic_id` 溯源、探索图 6 项治理、一手证据透视 `peek_intent_evidence` + 盲点破局官、宿主机共享 15,452 篇离线知识库 + `cmd/kb-sync` + 秒级索引、确认漏洞动态脱敏经验沉淀）
  - 特性分支 `feat/v2.8-muteki-src-absorption`（`design-v2.8.2`，PG 迁移标志 `src_planner_funnel_v20` / `planner_prompt_src_commander_v12` / `reporter_prompt_inline_poc_v4` / `reporter_trigger_cvss_v2`）：在 `6a2f16b` 之上选择性吸收 Project Muteki SRC 能力，落地 `CHG-008`（按需锁 + 19 个懒加载工具 + PG 实时投影交接）与 `CHG-009`（OOS 禁测域名过滤防假死锁 + `cvss_evaluate` 自动落库 + Reporter 强制评分与低危精炼/防模板臆测规范）
- **最后更新**：2026-12-24
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（开发分支 `feat/v2.8-muteki-src-absorption`，基线分支 `fix/v2.6-hardening-and-cleanup` / Tag `design-v2.7.1`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| Go 静态检查与竞态测试 | `已通过测试` | `go vet ./...` 0 警告；全新 PG 库 `bterx_v28_abfix_test` 上 `go test -p 1 -race -count=1 ./agent/... ./server/...` 全绿（`agent` 21.3s、`server` 89.4s，0 failures，0 data races，含 `CHG-009` OOS 域名隔离锁与 `cvss_evaluate` 持久化回归测试）；`traffic` 8.6s 全绿；基线 23/23 包全绿 |
| WebUI 类型检查与静态构建 | `已通过测试` | `cd web && npx tsc --noEmit && npm run build:static` 35/35 静态页全绿通过（含 `/system/knowledge` 只读知识库浏览器与 `SrcWorkbenchTab`） |
| 嵌入式单二进制（`INV-012`） | `已通过测试` | `CGO_ENABLED=0 go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.2' -o artex ./cmd/artex` 编译成功 |
| 本机 / 远端实例升级部署 | `预览实例待热更` | 蓝旭服务器（`lanxu-cf`）双入口运行中：主入口 `https://artex.nenuctf.pw`（`18919`）运行 `design-v2.8.0-6a2f16b`；预览实例 `18929` 当前运行 `290093e`（`CHG-008` + `CHG-009` 尚未热更至 `18929`，可在重跑公平 A/B 前一键热更） |
| `design-v2.8` 真实 SRC 目标长跑与评测 | `尚未验证` | 待真实目标长跑实测与对照实验后补充至 `design/experiments/` |

## 2. 明确暂不引入项（项目负责人拍板）

- **代理/网络层资产禁测闸门**（及容器出口 iptables 防火墙）：按负责人指示本轮**不引入**。
- **Scope 熔断器 & 7 粒度排除规则**：按负责人指示本轮**不引入**。

## 3. 当前待办清单

- [ ] **合入与实机部署验证**：评审 `feat/v2.8-muteki-src-absorption` 后部署到测试/生产实例，实测 Co-Pilot SRC 工作台、密封多身份 MITM 注入、OAST 外带回调与 DOCX/交接包全链路。
- [ ] **补充 `design-v2.8` 线上长跑与评测数据**：验证渐进式工具披露对 Worker Token 消耗的影响、SourceMap 还原命中率及 CVSS/报告冻结闭环效率。
- [ ] **离线 CVE 索引定时构建流水线**：定期通过 `agent.BuildAdvisoryIndex` 生成宿主机只读 `cve-index.db`。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
