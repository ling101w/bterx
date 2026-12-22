# CHG-006 `design-v2.7` Worker 轻型容器隔离、异步 Finding Verifier 与 Worker 顺手工具箱

- **日期**：2026-12-22
- **类型**：运行时容器隔离、误报自动筛查与组合利用联动、宿主机共享离线 CVE/信息收集工具
- **基础版本**：`design-v2.6.2`（`0baa739`）
- **目标分支**：`fix/v2.6-hardening-and-cleanup` → `docs/design-git` / `eco-scanner/main`
- **PG 迁移标志**：`src_planner_funnel_v16`
- **关联不变量**：`INV-001`、`INV-007`、`INV-008`、`INV-009`、`INV-012`、`INV-013`、`INV-014`

## 1. 改动概览

本次升级按“低内存开销、零侵入回退、模块化拆分”原则落地 3 项核心能力：

### 1.1 Worker 轻型容器化隔离（默认关闭，`ARTEX_WORKER_CONTAINER=1` 按需开启）

- 新增 [agent/worker_container.go](../../agent/worker_container.go)：
  - `WorkerContainerConfig` 与 `Validate()`：强校验禁止 `--network=host` / `container:*` 网络模式，默认 `bridge`、`--memory=1g --memory-swap=1g --cpus=1 --pids-limit=256 --cap-drop=ALL --security-opt=no-new-privileges`，可选只读共享词典挂载（`/opt/wordlists:ro`）；
  - `TaskContainerManager`：按任务单飞懒启 1 个轻量常驻容器，同任务并发意图复用该容器通过 `docker exec -i` 跑 `pi --mode rpc`；UDS 桥接目录建于短路径 `/tmp/bterx-uds/<hash>` 并挂载为 `/run/bterx-bridge`（规避 macOS 104 字节 / Linux 108 字节 `sockaddr_un.sun_path` 上限）；在 `Server.Close()` 中调用 `CloseAll` 统一清理容器与临时目录；
  - `containerPathMap`：在 Bridge 层完成 `/work <-> <hostTaskDir>` 双向路径映射并拦截 `..` 穿越，确保宿主机 `guard` 在容器模式下执行完全一致的目录隔离检查。
- 更新 [agent/worker_pi.go](../../agent/worker_pi.go)、[agent/worker.go](../../agent/worker.go)、[server/server.go](../../server/server.go)、[server/task_llm.go](../../server/task_llm.go)：新增 `startPiBridgeServerWithSocket` 支持 Unix Domain Socket 监听与退出清理，不向容器暴露任何宿主机 TCP 端口。
- 新增 [docker/Dockerfile.worker](../../docker/Dockerfile.worker) 与 [docker/uds-forwarder.mjs](../../docker/uds-forwarder.mjs)：基于 `node:22-bookworm-slim` 的轻型工作镜像（预装 `pi`、`python3`、`curl`、`jq`、`ripgrep`、`httpx`、`dnsx`、`katana`、`ffuf`；刻意不内置 Chromium 与 CVE/词典数据以控制内存与镜像体积），内置零依赖流式 UDS 转发器。

### 1.2 异步两段式 Finding Verifier + Planner 组合利用联动 + Dreamer 边界收窄

- 新增 [server/finding_verifier.go](../../server/finding_verifier.go)（由配置 `auto_verify_findings` / 环境变量 `ARTEX_AUTO_VERIFY_FINDINGS` 控制，并在 `GET/POST /api/settings` 暴露）：
  - **独立有界异步池**（上限 `2` 并发，`Server.Close()` 经 `verifierWG.Wait()` 排空，满足 `INV-009` / `INV-013`）；
  - **第 1 层 · 纯 Go 确定性快筛（0 Token）**：同任务同源 IP/端点/漏洞类自动标记 `duplicate`；优先读取节点 `verify_spec` 或由绑定流量自动推导规约并执行 `evidence.NewVerifier` 正负对照，直接裁决 `confirmed` 或 `false_positive`；
  - **第 2 层 · 轻量证伪型 Agent（硬上限 `6` 步 / `90s`）**：独立上下文、反假阴性护栏（无客观证伪依据时强制降级 `inconclusive` 保留 `pending`）；
  - **Reporter 门禁与双向回写 Planner**：开启后仅 `confirmed` 洞触发 `Reporter` 写报告；`confirmed` 且存在组合利用机会时发幂等 `verifier_chain_hint` 唤醒 Planner；`false_positive` 发 `verifier_disproved` 唤醒 Planner 防止假高危误导 `prove_goal`。
- 更新 [server/dreamer.go](../../server/dreamer.go)、[server/engine.go](../../server/engine.go)、[server/manager.go](../../server/manager.go)、[server/scheduler.go](../../server/scheduler.go)、[server/conversations.go](../../server/conversations.go)：新增 `ARTEX_DREAMER_MODE=auto|always|off`，开启 Verifier 时在短时单目标任务（≤45m 且 <2 主机）自动跳过 Dreamer，保留多资产/长跑全局拾遗。

### 1.3 Worker 顺手工具箱（宿主机共享离线 CVE 检索 + 批量信息收集）

- 新增 [agent/advisory_lookup.go](../../agent/advisory_lookup.go)（`cve_lookup`）：
  - 宿主机 Go 进程单份共享只读 SQLite FTS5 索引（`modernc.org/sqlite`，零 CGO、零每容器内存开销）与 JSONL 目录回退，提供 `BuildAdvisoryIndex` 索引构建器；
  - 内置 SemVer 版本区间匹配器 `VersionMatchesRange`（支持 `>=` / `<=` / `<` / `>` / `||` / `,`），自动排除已修复版本；返回结果强制携带 `INV-008` 实测确认提示。
- 新增 [agent/recon_tools.go](../../agent/recon_tools.go)（`recon_probe` + `js_extract` + `workerAvailableCLIHint`）：
  - `recon_probe`：受资产拦截闸门（`EvaluateAssetGate`）保护的并发 HTTP 存活/指纹/TLS 探测，并直接去重入库 `assets`；
  - `js_extract`：受资产拦截闸门保护的静态 HTML/JS 路由、参数与公开配置键提取；
  - 在 Worker 运行环境中追加 1 行工具箱与预装 CLI 速览，减少首轮 `which` 试探。
- 更新 [agent/toolcatalog.go](../../agent/toolcatalog.go)、[agent/worker.go](../../agent/worker.go)、[server/orchestration.go](../../server/orchestration.go)：仅向 `worker` 绑定 3 个新工具（严守 `INV-001`，不暴露给 `planner`），原子迁移标志由 `src_planner_funnel_v15` 递增至 **`src_planner_funnel_v16`**。

### 1.4 CI 配置修复

- 更新 [.github/workflows/ci.yml](../../.github/workflows/ci.yml)：将 `golangci-lint-action@v7` 的 `version: v2` 修正为 `version: latest`，并增加 `paths-ignore: ["design/**", "**/*.md"]` 避免纯文档改动重复触发 CI。

## 2. 验证结果（真实记录）

- **状态声明**：`已通过测试`（静态检查、非测试代码零 `_ =` 审查、17/17 包 PG `-race` 测试与双平台 `-tags embedui` 编译全绿；**线上/实机 Docker 长跑验证状态：`尚未验证`**）。
- **新增测试文件**：
  - [agent/worker_container_test.go](../../agent/worker_container_test.go)
  - [agent/advisory_lookup_test.go](../../agent/advisory_lookup_test.go)
  - [agent/recon_tools_test.go](../../agent/recon_tools_test.go)
  - [server/finding_verifier_test.go](../../server/finding_verifier_test.go)
- **真实命令结果**：
  1. `go vet ./...` → **PASS**（0 warnings）
  2. 新增/修改非测试 Go 行 `_ =` 审查 → **PASS**（0 违规）
  3. 干净 PostgreSQL 库 `bterx_v27_test` 全量 `go test -p 1 -race -count=1 ./...` → **PASS（17/17 含测试包全绿，0 failures，0 data races）**
  4. 双平台 `-tags embedui` 编译（`-X main.version=design-v2.7`）：macOS arm64 与 Linux amd64 构建并通过 `-h` 检查。

## 3. 回退方案

- 三项能力均向后兼容且带独立开关（`ARTEX_WORKER_CONTAINER` 默认关闭、`auto_verify_findings` 默认关闭、`cve_lookup` 无索引时降级提示不报错）；如需回退代码至上一基线：
  ```bash
  git checkout design-v2.6.2
  ```
