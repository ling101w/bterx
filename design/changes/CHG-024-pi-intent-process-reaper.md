# CHG-024: Pi Worker 意图级防孤儿进程双保险收割（环境变量染色 + Linux cgroup v2 Scope）

- **日期**：2026-12-25
- **分支**：`feat/v2.8-muteki-src-absorption`

## 1. 用户原始需求与触发背景

> 蓝旭服务器内存排查发现 Task `#168`（已停止）在 `i20316` 中派生的 12 个 headless Chromium 进程树（`--remote-debugging-port=9333`）空挂 3 小时以上白占约 900 MB 内存，同时 `@playwright/cli`（`cliDaemon.js` 使用 `detached: true`）在退出后同样会脱离 `Setpgid` 进程组沦为孤儿进程。负责人要求将两层防孤儿收割方案落地：
> 1. 环境变量染色（`ARTEX_INTENT_TAG`）+ 意图退出 `/proc/<pid>/environ` 全量扫杀；
> 2. Linux 内核级 `systemd-run --user --scope`（per-intent cgroup v2 作用域隔离 + 内存/进程数上限）。

## 2. 改造前与改造后

| 维度 | 改造前 | 改造后 |
|---|---|---|
| **宿主机 Pi 进程隔离** | 仅 `Setpgid: true` 启动 `pi`，意图结束调用 `syscall.Kill(-pidNum, SIGKILL)`；任何调用 `setsid()` / `detached: true` / `nohup` 的后代进程（如 Chromium `zygote`/`crashpad_handler`、`@playwright/cli` daemon、后台 Python 代理）脱离原 PGID 后永久滞留宿主机内存 | 新增 `agent/intent_reap.go`、`agent/intent_reap_linux.go`、`agent/intent_reap_other.go` 实现宿主机双保险隔离：<br>① **Layer 1（环境变量染色扫杀）**：每次执行注入唯一 `ARTEX_INTENT_TAG=t<taskID>_i<intentID>_<rand>`（同时在 `buildPiEnv` 剥离旧值并在容器模式下同步染色），意图收尾及中止时遍历本 UID 下 `/proc/<pid>/environ` 精确匹配并 `SIGKILL`（命中时 50ms 后复扫防 fork 竞态）；<br>② **Layer 2（Linux cgroup v2 用户态 Scope）**：默认 `ARTEX_PI_CGROUP_SCOPE=auto`（`sync.Once` 2s 探测），若当前环境支持 `systemd-run --user --scope` 则在独立 `artex-pi-<tag>.scope` 内启动 `pi`，自动按用户委派控制器附加 `MemoryMax`（默认 `2G`，`ARTEX_PI_MEMORY_MAX` 可调）与 `TasksMax`（默认 `512`，`ARTEX_PI_TASKS_MAX` 可调）；退出/取消/超时时 `systemctl --user kill --signal=SIGKILL` 原子连根拔起整棵 cgroup 进程树，即使子进程 `env -i` 清空环境变量也无法逃逸；不支持 systemd user scope 的环境自动静默降级至 `Setpgid` + `ARTEX_INTENT_TAG` |
| **多路径退出一致性** | `killGroup` 仅执行 `syscall.Kill(-pidNum, SIGKILL)` 且无锁 | `worker_pi.go` 将 `killGroup` 统一收敛到带互斥锁保护的 `intentProcHandle.Cleanup(pidNum)`，覆盖正常 `defer`、context 取消、硬超时与收尾宽限到期全部退出路径 |

## 3. 影响范围与不变量核查

- **不变量核查**：`INV-001` ~ `INV-014` 全部满足；增强了 `INV-005`（单意图目录与进程资源隔离）与 `INV-013`（任务退出与停机排空零宿主机残留）；未变更数据库 Schema（仍 69 表）、未变更内置工具 Schema 与默认提示词，无需递增迁移标志。
- **兼容性与回退**：保留 `buildPiEnv` 原签名；设置 `ARTEX_PI_CGROUP_SCOPE=off` 可随时关闭 systemd scope；整次改动可通过 `git revert <commit>` 无损回退。

## 4. 验证记录

| 检查项 | 命令与真实结果 | 状态 |
|---|---|---|
| 跨平台静态检查 | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`（0 错误 0 告警） | `已通过测试` |
| macOS 竞态单测 | `go test -race -count=1 ./agent -run "TestNewIntentProcessTag\|TestEnvironHasKeyValue\|TestResolvePiScope\|TestBuildPiModelsJSONAndEnv\|TestPi\|TestExecuteWithPi"`（8.15s 全绿） | `已通过测试` |
| 蓝旭 Linux 真机隔离实测 | 交叉编译 `agent_linux.test` 于 `lanxu-cf`（Ubuntu 24.04 + systemd user cgroup v2 `cpu memory pids`）真机运行：`TestReapTaggedProcessesKillsDetachedSetsidChild`、`TestSystemdUserScopeReapsEnvClearedDetachedChildIfAvailable`（0.06s，实测连根收割 `setsid + env -i` 逃逸进程）、`TestExecuteWithPiEndToEndMockRPC`（0.11s）等 6/6 全绿 | `已通过测试` |
| 嵌入式单二进制编译与 `/` 冒烟（`INV-012`） | `CGO_ENABLED=0 go build -trimpath -tags embedui ./cmd/artex` 编译通过 | `已通过测试` |
