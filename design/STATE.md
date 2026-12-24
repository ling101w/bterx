# BTERX 当前运行状态与待办清单（STATE）

- **当前开发基线**：双轨演进至 `design-v2.8`
  - 基线分支 `fix/v2.6-hardening-and-cleanup`（`design-v2.8.0-6a2f16b`）：补齐 6 项纯 Go 核心能力（审批冻结墙钟、不可伪造 `artifact_id`/`traffic_id` 溯源、探索图 6 项治理、一手证据透视 `peek_intent_evidence` + 盲点破局官、宿主机共享 15,452 篇离线知识库 + `cmd/kb-sync` + 秒级索引、确认漏洞动态脱敏经验沉淀）
  - 特性分支 `feat/v2.8-muteki-src-absorption`（`design-v2.8.4`，PG 迁移标志 `src_planner_funnel_v21` / `planner_prompt_src_commander_v13` / `worker_prompt_compact_v9` / `reporter_prompt_inline_poc_v4` / `reporter_trigger_cvss_v2`）：在 `6a2f16b` 之上选择性吸收 Project Muteki SRC 能力，并先后完成 `CHG-008`（19 个懒加载 SRC 工具 + PG 实时投影交接）、`CHG-009`（OOS 禁测域名过滤 + `cvss_evaluate` 自动落库 + Reporter 精炼规范）、`CHG-010`（全并发无锁调度 + 删除 `workpad`/`playbook`/`subtask` + 纯 PG 实时投影）与 `CHG-011`（接通全部 5 处未接孤岛：OAST 自动监听、Verifier 第 8 模式 OOB、`monitors` 后台定时轮询、`refusal_guard`、`ReauthTracker`；清除 `supervisor_tools.go` 863 行、13 个幽灵工具名与 `asset_observations` 幽灵表；精简版正向 `Dreamer` 回归并与 `Challenger` 划清一正一反边界；修复 `ComputeBarrenStreak()` 普通观察 fact 清零导致 Challenger 睡死 Bug）
- **最后更新**：2026-12-24
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（开发分支 `feat/v2.8-muteki-src-absorption`，基线分支 `fix/v2.6-hardening-and-cleanup` / Tag `design-v2.7.1`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| Go 静态检查与竞态测试 | `已通过测试` | `go vet ./...` 0 警告；全新 PG 库 `bterx_v284_final_test` 上全仓 `go test -p 1 -race -count=1 ./...` 23/23 有测试包全绿（`agent` 23.7s、`db` 21.8s、`server` 91.3s、`traffic` 9.0s、`evidence` 5.5s，0 failures，0 data races） |
| WebUI 类型检查与静态构建 | `已通过测试` | `cd web && npx tsc --noEmit && npm run build:static` 35/35 静态页全绿通过（含 `/system/knowledge` 只读知识库浏览器与 `SrcWorkbenchTab`；`CHG-010`/`CHG-011` 未改动前端文件） |
| 嵌入式单二进制（`INV-012`） | `已通过测试` | `CGO_ENABLED=0 go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.4' -o /tmp/artex-v284-final ./cmd/artex` 编译成功（64M） |
| 本机 / 远端实例升级部署 | `预览实例待热更` | 蓝旭服务器（`lanxu-cf`）双入口运行中：主入口 `https://artex.nenuctf.pw`（`18919`）运行 `design-v2.8.0-6a2f16b`；预览实例 `18929` 当前运行 `290093e`（`CHG-008`~`CHG-011` 已逐版推 GitHub，暂未热更 `18929`） |
| `design-v2.8` 真实 SRC 目标长跑与评测 | `尚未验证` | 待真实目标长跑实测与对照实验后补充至 `design/experiments/` |

## 2. 明确暂不引入项（项目负责人拍板）

- **代理/网络层资产禁测闸门**（及容器出口 iptables 防火墙）：按负责人指示本轮**不引入**。
- **Scope 熔断器 & 7 粒度排除规则**：按负责人指示本轮**不引入**。

## 3. 当前待办清单

- [ ] **架构债收口（`v2.8.5` 进行中）**：① 将内置 Prompt 与内置工具绑定升级为「代码即真相（Code as Source of Truth）」，彻底删掉 `server/orchestration.go` 20+ 个历史 `v1..v21` 迁移补丁（同时 100% 保留用户 UI 自定义覆盖）；② 打通 `save_material`/`task_intelligence` 凭据到 AES-256-GCM 密封 `vault`/`task_identities` 的零 LLM 确定性桥接。
- [ ] **合入与实机部署验证**：评审 `feat/v2.8-muteki-src-absorption` 后部署到测试/生产实例（或热更 `18929` 重跑 A/B），实测无锁全并发调度、Co-Pilot SRC 工作台、密封多身份 MITM 注入、OAST 外带回调与 DOCX/交接包全链路。
- [ ] **补充 `design-v2.8` 线上长跑与评测数据**：验证渐进式工具披露对 Worker Token 消耗的影响、SourceMap 还原命中率及 CVSS/报告冻结闭环效率。
- [ ] **离线 CVE 索引定时构建流水线**：定期通过 `agent.BuildAdvisoryIndex` 生成宿主机只读 `cve-index.db`。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
