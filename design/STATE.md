# BTERX 当前运行状态与待办清单（STATE）

- **当前开发基线**：双轨演进至 `design-v2.8`
  - 基线分支 `fix/v2.6-hardening-and-cleanup`（`design-v2.8.0-6a2f16b`）：补齐 6 项纯 Go 核心能力（审批冻结墙钟、不可伪造 `artifact_id`/`traffic_id` 溯源、探索图 6 项治理、一手证据透视 `peek_intent_evidence` + 盲点破局官、宿主机共享 15,452 篇离线知识库 + `cmd/kb-sync` + 秒级索引、确认漏洞动态脱敏经验沉淀）
  - 特性分支 `feat/v2.8-muteki-src-absorption`（`design-v2.8.7`）：在 `6a2f16b` 之上选择性吸收 Project Muteki SRC 能力，并完成全部 7 轮精益化改造与全仓复查：
    - `CHG-008`：懒加载 SRC 工具补齐 + 同资产 PG 实时投影交接；
    - `CHG-009`：OOS 禁测域名过滤 + `cvss_evaluate` 自动落库 + Reporter 强制评分与精炼规范；
    - `CHG-010`：彻底删除意图互斥锁实现 100% 全并发无锁调度、删除 `workpad`/`playbook`/`subtask`、取消静态磁盘 `briefs/` 收口为纯 PG 实时投影；
    - `CHG-011`：接通空壳孤岛（`monitors` 后台 60s 轮询、`refusal_guard`、`ReauthTracker` 等）、清理 `supervisor_tools.go`（863 行）/13 个幽灵工具名/`asset_observations` 幽灵表、精简正向 `Dreamer` 回归并修复 `ComputeBarrenStreak()` 普通 fact 清零 Bug；
    - `CHG-012`：内置 Prompt 与内置工具升级为「代码即真相（Code as Source of Truth）」（删除 `server/orchestration.go` 中 18 个历史 `v1..v21` 迁移补丁，净减 548 行，100% 保留用户 UI 定制覆盖），并补齐 `save_material` → AES-256-GCM 密封 `vault`/`task_identities` 零 LLM 确定性桥接；
    - `CHG-013`：按负责人指令彻底移除原生 OAST 模块（删除 `oast/` 包、`evidence/verifier_oob.go`、`oast_allocate`/`oast_poll` 懒加载工具、3 条 OAST API 路由与前端 OAST 控制台，确定性验真器收口为 7 模式、披露工具收口为 23 个 0 幽灵、开机零 OAST 监听）；
    - `CHG-014`：按负责人指令完成第一档 5 项高确定性冗余清理（移除后台 LLM 凭据整理 Agent + 30s 轮询、将 `pitfall_cards.go` 迁移至 `knowledge/04-false-positive-pitfalls.md`、移除工作台 `workbench_suggestions`/`workbench_todos`、移除 `selfupdate/` 在线自更新框架、移除命令拦截 LLM-as-a-Judge / `intercept/jev` 与附属脚本快照 AST 链并卸载 `mvdan.cc/sh/v3`），非测试 Go 代码净减 6,841 行（`118,773` → `111,932`）、Schema 降至 `72` 表。
- **最后更新**：2026-12-24
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（开发分支 `feat/v2.8-muteki-src-absorption`，基线分支 `fix/v2.6-hardening-and-cleanup` / Tag `design-v2.7.1`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| Go 静态检查与竞态测试 | `已通过测试` | `go mod tidy && go vet ./...` 0 警告（已卸除 `mvdan.cc/sh/v3`）；全新 PG 库 `bterx_v287_tier1_trim_test` 上全仓 `go test -p 1 -race -count=1 ./...` **20/20 有测试包全绿**（`agent` 21.5s、`db` 21.8s、`intercept` 1.7s、`server` 89.3s、`traffic` 8.7s、`evidence` 5.6s、`vault` 2.8s，0 failures，0 data races） |
| 全仓孤岛与幽灵静态复查 | `已通过测试` | Schema `72/72` 张表 0 幽灵表；`23/23` 披露工具 0 幽灵名；`oast/`、`selfupdate/`、`intercept/jev/`、后台 LLM 凭据整理、`pitfall_cards` 与建议/待办 0 残留 |
| WebUI 类型检查与静态构建 | `已通过测试` | `cd web && npx tsc --noEmit` 0 错误；`npm run build:static` 35/35 静态页全绿通过并同步至 `server/webui/dist` |
| 嵌入式单二进制与实机冒烟（`INV-012`/`INV-013`） | `已通过测试` | `CGO_ENABLED=0 go build -trimpath -tags embedui -ldflags='-s -w -X main.version=design-v2.8.7'` 成功（63M）；临时 PG 库实机启动验证 `/`、`/system/intercept/`、`/system/settings/` 均 HTTP `200`、`/api/health` `{"ok":true}`、`CRED_AGENT=0`、`system_tools=77`、`SIGTERM` 退出码 `0` |
| 远端实例升级部署 | `待负责人拍板热更` | 蓝旭服务器（`lanxu-cf`）双入口运行中：主入口 `https://artex.nenuctf.pw`（`18919`）运行 `design-v2.8.0-6a2f16b`；预览实例 `18929` 当前运行 `290093e`（已按要求逐版推送 GitHub，暂未热更 `18929`） |
| `design-v2.8` 真实 SRC 目标长跑与评测 | `尚未验证` | 待真实目标长跑实测与对照实验后补充至 `design/experiments/` |

## 2. 明确暂不引入项（项目负责人拍板）

- **代理/网络层资产禁测闸门**（及容器出口 iptables 防火墙）：按负责人指示本轮**不引入**。
- **Scope 熔断器 & 7 粒度排除规则**：按负责人指示本轮**不引入**。

## 3. 当前待办清单

- [ ] **实机热更与公平 A/B 长跑评测**：确认时机后将 `feat/v2.8-muteki-src-absorption`（`design-v2.8.7`）热更至 `18929` 或测试实例，实测全并发无锁调度、Dreamer+Challenger 双后台协作、自动密封 Vault 桥接与 CVSS 落库全链路。
- [ ] **补充 `design-v2.8` 线上长跑与评测数据**：验证渐进式工具披露对 Worker Token 消耗的影响、SourceMap 还原命中率及 CVSS/报告冻结闭环效率。
- [ ] **离线 CVE 索引定时构建流水线**：定期通过 `agent.BuildAdvisoryIndex` 生成宿主机只读 `cve-index.db`。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
