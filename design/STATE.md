# BTERX 当前运行状态与待办清单（STATE）

- **当前开发基线**：`design-v2.8`（特性分支 `feat/v2.8-muteki-src-absorption`，基于 `design-v2.7.1` / `6a2f16b`，PG 迁移标志 `src_planner_funnel_v18`）
- **最后更新**：2026-12-24
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（开发分支 `feat/v2.8-muteki-src-absorption`，基线分支 `fix/v2.6-hardening-and-cleanup` / Tag `design-v2.7.1`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| Go 静态检查与竞态测试 | `已通过测试` | `go vet ./...` 0 警告；全新 PG 库 `bterx_v28_test` 上 `go test -p 1 -race -count=1 ./...` 23/23 含测试包全绿（0 failures，0 data races）；新增关键写路径无静默 `_ =` 吞错 |
| WebUI 类型检查与静态构建 | `已通过测试` | `cd web && npx tsc --noEmit && npm run build:static` 全绿通过 |
| 嵌入式单二进制（`INV-012`） | `已通过测试` | `CGO_ENABLED=0 go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8' -o artex ./cmd/artex` 编译成功；临时启动实测 `/` 与 `/function/tasks/detail/` 均返回 HTTP `200` |
| 本机 / 远端实例升级部署 | `预览实例已部署` | 蓝旭服务器已实现双入口并行：主入口 `https://artex.nenuctf.pw`（`18919`）保持原版 `design-v2.8.0-6a2f16b`；独立预览实例 `bterx-v28-src.service`（`18929`，独立克隆库 `bterx_v28_src_preview`）运行 `feat/v2.8-muteki-src-absorption` |
| `design-v2.8` 真实 SRC 目标长跑与评测 | `尚未验证` | 待合入并部署后执行端到端对照实测 |

## 2. 明确暂不引入项（项目负责人拍板）

- **代理/网络层资产禁测闸门**（及容器出口 iptables 防火墙）：按负责人指示本轮**不引入**。
- **Scope 熔断器 & 7 粒度排除规则**：按负责人指示本轮**不引入**。

## 3. 当前待办清单

- [ ] **合入与实机部署验证**：评审 `feat/v2.8-muteki-src-absorption` 后部署到测试/生产实例，实测 Co-Pilot SRC 工作台、密封多身份 MITM 注入、OAST 外带回调与 DOCX/交接包全链路。
- [ ] **补充 `design-v2.8` 线上长跑与评测数据**：验证渐进式工具披露对 Worker Token 消耗的影响、SourceMap 还原命中率及 CVSS/报告冻结闭环效率。
- [ ] **离线 CVE 索引定时构建流水线**：定期通过 `agent.BuildAdvisoryIndex` 生成宿主机只读 `cve-index.db`。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
