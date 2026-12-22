# BTERX 当前运行状态与待办清单（STATE）

- **当前基线版本**：`design-v2.6.2`（`0baa739`，WebUI `2.6.0`，PG 迁移标志 `src_planner_funnel_v15`）
- **最后更新**：2026-12-22
- **代码仓库**：
  - GitHub：`https://github.com/ling101w/bterx`（分支 `docs/design-git` / `fix/v2.6-hardening-and-cleanup`，Tag `design-v2.6.2`）
  - ByteDance Codebase：`git@code.byted.org:zhangyi.ek1ng/Eco-Scanner.git`（分支 `fix/v2.6-hardening-and-cleanup`，Tag `design-v2.6.2`）

## 1. 当前部署与验证基线

| 维度 | 当前状态 | 说明 |
|---|---|---|
| 静态检查与竞态测试 | `已通过测试` | `go vet ./...` 0 警告；全新 PG 库 `go test -p 1 -race -count=1 ./...` 17/17 含测试包全绿（0 failures，0 data races）；CI 已接入 PG16 `-race`、增量 `golangci-lint`、Biome 与 `-tags embedui` 构建 |
| 本机运行实例 | `已部署运行` | `http://127.0.0.1:8787`（`-tags embedui`，PG 已生效 `llm_profiles.max_concurrency` 与 `src_planner_funnel_v15`） |
| 蓝旭远端实例 | `已部署运行` | `https://artex.nenuctf.pw`（`100.64.0.35:18919`，`-tags embedui`，PG 已生效 `llm_profiles.max_concurrency` 与 `src_planner_funnel_v15`） |
| `design-v2.6.2` 线上过夜长跑 | `尚未验证` | 历史版本长跑与评测记录见 `design/changes/` 与 `design/experiments/` |

## 2. 当前待办清单

- [ ] **完成 `design-v2.6.2` 过夜长跑验证**：重点观察统一 `max_concurrency` 并发信号量在固定并发配额网关下的 429 压制效果、动态续时硬顶收敛表现与 `Server.Close()` 尾部日志排空。
- [ ] **Finding Verifier（异步漏洞筛查 + 组合利用提醒 + Dreamer 边界收窄 · TODO）**：
  - **定位**：插在 `Worker.report_finding`（`status=pending`，保持零阻塞 `INV-009`）之后、`Reporter` 之前，复用现有 `findings.status`、`evidence/verifier.go`、`finding_retests` 与 `finding_cases` 底座，通过独立开关控制（如 `auto_verify_findings`）。
  - **两段式筛查**：
    1. **纯 Go 确定性快筛（0 Token）**：同源 IP/路径/漏洞类自动归并 `duplicate`；检查证据完整性，并对 IDOR/CORS/重定向/敏感泄露/盲注等优先自动执行 `verify_poc` 正负对照；
    2. **轻量“证伪型”验证 Agent**：独立上下文（假设为误报、尝试推翻），硬上限 `6~8` 步 / `90s`，独立小并发（`1~2`）防抢占主循环配额，输出四态裁决：`confirmed`（仅实锤才触发 `Reporter` 写报告与告警）、`duplicate`、`false_positive`（仅拿到确凿证伪依据时标误报，同步降级节点并写 1 句客观原因防 Planner 误判达标）、`inconclusive`（环境波动/缺凭据/复杂状态机保留 `pending` 防误杀）。
  - **组合利用联动 & Dreamer 分工**：实锤 `confirmed` 时顺手提取 `primitive` 与 `chain_opportunity`，命中跨资产/跨洞组合机会立刻通过幂等事件 `verifier_chain_hint` 唤醒 Planner（Verifier 自身绝不深挖组合链）；Dreamer 职责同步收窄为“无洞期/多资产全局拾遗、事实矛盾巡检与久攻不下换面建议”，并支持按单目标/多资产任务按需开关。
- [ ] **Worker 轻型容器化隔离（TODO · 架构规划）**：
  - **形态**：首选**每任务 1 个轻量常驻容器**（挂载 `<taskDir>:/work`，各意图通过 `docker exec -i` 并发运行 `pi --mode rpc`，任务结束统一 `docker rm -f`）；多租户强隔离场景再升级为每意图一次性容器或 gVisor (`runsc`) / Kata 微虚机。
  - **待改 4 项工程点**：
    1. Bridge 通道改造：将 `startPiBridgeServerFull`（当前监听 `127.0.0.1:0`）改为挂载任务级 Unix Domain Socket（`/run/bterx-bridge.sock`）回连宿主机黑板工具、护栏与 `pi_llm_proxy`，不向容器暴露宿主机端口；
    2. 路径双向映射：在 Bridge 层做容器 `/work` 与宿主机 `<runDir>` 路径转换，保证 `guard` 越界检查与 `listRunDirArtifacts` 一致；
    3. 独立网络与出口代理边界：使用独立 Docker bridge 网络走宿主机 MITM/出口代理（禁止 `--network=host`），阻断容器访问宿主机 `127.0.0.1`、PG `5432` 与云元数据 `169.254.169.254`；
    4. 轻量安全工具镜像与 cgroup 硬限：预装 `node/pi`、`python3`、`curl` 及常用扫描 CLI（~300–500MB），统一加 `--memory=1g --cpus=1 --pids-limit=256 --cap-drop=ALL --security-opt=no-new-privileges`。
- [ ] **补全端到端 SRC 对照评测表**：记录相同目标下的有效高/中危漏洞数、总耗时与总花费（见 `design/experiments/EXP-002-v1-vs-v2.md`）。
- [ ] **P2 结构性代码拆分（独立 PR）**：按领域拆分 `server/server.go`、`server/server_mgmt.go` 与 `server/orchestration.go` 巨型文件。
- [ ] **决定本地工作区独立改动归属**：评估是否将 `bterx-planner-integrity` 中保留的 `findings_by_severity` + `list_findings` 过滤改动合入主线。

> 历史版本演进、架构决策原因与完整变更流水已拆分至 `design/decisions/`（ADR）、`design/changes/`（CHG）与 `design/experiments/`（EXP）。
