# BTERX 项目当前状态（v1）

- **当前版本标签**：`v1`（基于 `baseline` 落地参考 Ncode 的 6 项改造）
- **最后更新**：2026-12-17
- **本地运行状态**：本机 `http://127.0.0.1:8787`（proxy `127.0.0.1:8788`）已以 `-tags embedui` 运行 V1 代码，PG 迁移标志 `src_planner_funnel_v8`、`planner_prompt_src_commander_v8`、`worker_prompt_compact_v6` 均已生效。

## 1. 当前阶段

- `v1`（借鉴 Ncode 的 6 项改造）已完成代码实现、`-race` 单测验证与本地 `8787` 部署。
- 已在 `docs/design-git` 分支用 Git 完整沉淀 `baseline` → `v1` 的共同代码与设计演进树。
- **下一步核心任务**：用同一批授权/受控 SRC 目标对照实测 `baseline` 与 `v1`（按 [EXP-001-baseline-vs-v1.md](experiments/EXP-001-baseline-vs-v1.md) 填表），再决定下一版 `v2` 方向。

## 2. 最近已完成（验证状态已严格区分）

| 项目 | 归属版本 | 当前状态 | 证据说明 |
|---|---|---|---|
| SRC 调度收敛、Pi Go LLM 代理、提示词瘦身、零工具 `planner_memo`、智能工具摘要 | `baseline` | 已实现 + 已通过单测 | 标签 `baseline`（`2898940`） |
| Ncode 6 项改造（工具次数主预算、单行进展上报、5 重型工具 Schema 瘦身 40.2%、按资产 `briefs/` + 第 2 轮换面纪律、Pi 实时时钟戳、重启孤儿智能对账） | `v1` | **已实现 + 已通过 `-race` 单测 + 已部署 `8787`；端到端 SRC 对照评测尚未验证** | 标签 `v1`；PG 实测 5 工具 Schema+Desc 从 13,283B 降至 7,949B |

## 3. 已确认的问题（已知失败 / 遗留缺口）

1. **历史遗留的 3 个无关单测失败**（`baseline` 之前即已存在）：
   - `agent`: `TestCaptureApprovalLifecycle`、`TestGraphOverviewExpandsAssociatedCompanyScope`
   - `server`: `TestFindingWorkflowAutoHintToPlannerAndSetting`
2. **本地 `feat/src-planner-refactor` 工作区存在未入版改动**（本 `docs/design-git` 分支未混入）：`agent/tools.go` 的 `findings_by_severity` + `list_findings` 过滤参数改动及 `agent/findings_severity_test.go`，后续可单独评估合入 `v2`。
3. **旧 `docs/` 多份文档与源码漂移**：见 [ARCHITECTURE.md](ARCHITECTURE.md) 第 5 节，开发与查阅以 `design/` 与源码为准。
4. **普通 `fact` 仍无全自动独立复现验真**，`parent_ids` 仅表达血缘而非完整真值维护系统（TMS）。

## 4. 尚未验证的架构假设（严禁当成已证实结论）

- **H1**：工具调用次数主预算（`60/120/200/260`）在真实 SRC 长任务中，是否比纯墙钟预算减少慢思考/429 导致的提前腰斩，并提升有效漏洞产出？
- **H2**：`last_progress_note` 直出到 `running_intents` 后，Planner 的 `get_worker_trace` 轮询调用次数能否明显下降？
- **H3**：`briefs/asset_<id>.md` + 第 2 轮换面纪律，能否在同资产多轮攻坚中实质降低重复探测且不引入旧简报锚定偏差？
- **H4**：5 个重型工具 Schema 瘦身 40.2% 后，弱模型的填参正确率是否保持零退化？

## 5. 待探讨设计扩展（用户批注）

- **Dreamer 能力边界扩展**：当前仅做跨资产组合线索提炼，后续可评估是否在不引入工具调用的前提下扩展跨子域模式迁移、高危链缺口诊断与事实矛盾巡检提醒。

## 6. 暂时不要重新尝试的方案

- 重新引入 `triage_assets` S/A/B/C 前置评级漏斗（`2bc964a` 已退场）。
- 重新给 Planner 绑定 `update_playbook` 独立工具（`0efa4be` 已改零工具 `<planner_memo>`）。
- 默认自动将离线机理卡/资产备注灌入 Worker System Prompt（保持 Pull-First 按需检索）。
- 把 `verify_poc` 放回一线 Worker 做入库硬阻塞（保持优先入库 + 下游验真）。
- 编译部署 `artex` 时省略 `-tags embedui`。

## 7. 下次开发交接建议

1. 用 `8787`（`v1`）与 `baseline` 跑 1~2 组同目标 SRC 对照实验，将真实结果补入 [EXP-001-baseline-vs-v1.md](experiments/EXP-001-baseline-vs-v1.md)。
2. 结合实测结果讨论 Dreamer 扩展与 `findings_by_severity` 合入，规划 `v2`。
3. 顺手修复上述 3 个历史遗留单测，让全仓 `go test -race ./...` 回归全绿。
