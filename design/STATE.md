# BTERX 当前运行状态与待办清单（STATE）

- **当前基线版本**：`design-v2.7`（WebUI `2.6.0`，PG 迁移标志 `src_planner_funnel_v16`）
- **最后更新**：2026-12-22
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（分支 `docs/design-git` / `fix/v2.6-hardening-and-cleanup`，Tag `design-v2.6.2`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`（分支 `fix/v2.6-hardening-and-cleanup`，Tag `design-v2.6.2`）

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| 静态检查与竞态测试 | `已通过测试` | `go vet ./...` 0 警告；全新 PG 库 `go test -p 1 -race -count=1 ./...` 17/17 含测试包全绿（0 failures，0 data races）；新增代码 0 处 `_ =` 违规 |
| 本机运行实例 | `已部署运行` | `http://127.0.0.1:8787`（`-tags embedui`，PG 已生效 `src_planner_funnel_v16`、`auto_verify_findings` 开关与新 Worker 工具） |
| 蓝旭远端实例 | `已部署运行` | `https://artex.nenuctf.pw`（`100.64.0.35:18919`，`-tags embedui`，PG 已生效 `src_planner_funnel_v16`） |
| `design-v2.7` 线上过夜长跑 | `尚未验证` | 历史版本长跑与评测记录见 `design/changes/` 与 `design/experiments/` |

## 2. 当前待办清单

- [ ] **完成 `design-v2.7` 线上实测验证**：验证 `auto_verify_findings` 开启后的误报拦截率与组合利用提示命中率、轻量 Worker 容器在实机 Docker 下的冷启动与内存占用，以及离线 CVE SQLite FTS5 索引注入后的命中表现。
- [ ] **离线 CVE 索引定时构建流水线**：编写离线同步脚本，定期将 NVD / OSV / CISA KEV 与精简模板元数据通过 `agent.BuildAdvisoryIndex` 生成只读 `cve-index.db` 供宿主机挂载。
- [ ] **补全端到端 SRC 对照评测表**：记录相同目标下的有效高/中危漏洞数、总耗时与总花费（见 `design/experiments/EXP-002-v1-vs-v2.md`）。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。
- [ ] **决定本地工作区独立改动归属**：评估是否将 `bterx-planner-integrity` 中保留的 `findings_by_severity` + `list_findings` 过滤改动合入主线。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
