# CHG-000 基线（baseline）之前的架构演进整理

- **整理日期**：2026-12-17
- **覆盖范围**：上游 `0.3.27` → `baseline`（参考 Ncode 修改前的基线 `2898940`）
- **信息可靠性原则**：以下严格区分**【历史证据支持】**、**【基于代码推断】**与**【无法确认】**，不虚构任何未记录的决策动机或实验数据。

## 一、可恢复的真实演进阶段（【历史证据支持】，来源：仓库提交记录与源码）

| 阶段 | 关键里程碑（提交锚点） | 真实落地的架构变化 |
|---|---|---|
| **阶段 1：统一任务指挥官与权限收敛** | `fb959d7`、`775efbf`、`1a77549` | 合并统一 Task Commander（Planner 集成主动模型分级与督战控制）；收紧 Planner 工具白名单与 `prove_goal` 验收守卫；清理未使用的上游资产与过期历史文档。 |
| **阶段 2：Worker 续租、局部黑板与原生 Pi 接入** | `27e653c`、`ed81eac`、`46ed337`、`2f156e0`、`0a00e61` | 引入基于进展的 Worker 续租与任务级资产隔离；新增 `WORKPAD.json` 局部战术黑板、清爽换班接力与 1 层快模型副手 `delegate_subtask`；接入离线 `kb_query` 与 `pi --mode rpc` 运行时适配器。 |
| **阶段 3：SRC 调度重构、权限分离与 Pull-First** | `9ba12e3`、`2be7654`、`ffbd2d4`、`0bca351`、`916c55a`、`7401f62`、`31ba086` | 引入 Go 层 Quiet Gate、双车道调度（`recon`/`deep`）与同 Host 互斥；Pi 原生工具全量桥接 `PreToolUse`/`PostToolUse` 护栏；将执行控制与 `retract_fact` 追加式证据修订分离；关闭机理卡/资产备注默认自动注入改为 Pull-First 按需检索；增加事件去重、终态保护与协调者连续失败暂停。 |
| **阶段 4：SRC 实战纵深与安全隔离** | `5bc763f`、`2fc9cce`、`1d5a647`、`68c82e8`、`205ac9b`、`3f3a338`、`ff275bb`、`676dd9e` | 移除残余 CTF 逻辑；新增纯 Go Proof-Carrying 验真器（`evidence/verifier.go`，不含 OOB）、`diff_identity`、Nonce 围栏（`agent/data_envelope.go`）与后台无工具 `Dreamer`；Worker 默认切换为原生 Pi；新增 `escalate_work` 双层 Nonce 围栏原地升档、任务物料/凭据库，并将验真下沉到下游 `reporter`/`retester`；停用旧 `chain_reviewer`；多主机清单自动关闭 `seed_first_intent`；为 `steer_work` 加 2m 冷却与单意图 3 次上限。 |
| **阶段 5：抗限流与降框架损耗（→ 形成 `baseline`）** | `df0dd02`、`cf328fc`、`2bc964a`、`a2e163f`、`a028ff6`、`04ade2f`、`0efa4be`、`2898940` | 为 Pi 增加本地 Go LLM 代理并发闸门（防 429/4055 雪崩）与配额故障转移；退场 `triage_assets` S/A/B/C 漏斗；裁剪重叠工具并将 Planner 提示词从 ~6,222 字符精简至 ≤2,200 字符；≥15 行纯主机清单由 Go 确定性预入资产；Pi 压缩检查点按意图/同资产隔离；用零工具 `<planner_memo>` 替代 `update_playbook`；用信号感知 `smartToolResultSummary` 替代 `firstLine` 摘要。 |

## 二、设计意图说明（【基于代码与对话证据推断】）

- **主线驱动力**：从“赛题/通用多角色堆叠架构”持续收敛向“日常企业 SRC 实战导向的低损耗单指挥官 + 强自治 Worker”架构。
- **反复权衡后定型的方向**：
  - 全量 MITM 录包在 `2be7654` 曾改为按需 `bterx-capture`，但在 `68c82e8` 按实战留证体验恢复默认全量录包并保留设置开关 `worker_full_mitm_capture`（有明确证据支持）。
  - `triage_assets` 与 `update_playbook` 在 `9ba12e3` 引入后，经过实战对比发现引入明显框架额外损耗（增加开局空转和多余工具往返），在 `2bc964a` 与 `0efa4be` 主动退场（有明确证据支持）。

## 三、无法确认的历史信息（【明确留空，禁止虚构】）

- 早期 `0.3.27` 上游分支之前的原始设计讨论、历史完整基准分数明细（不同内部受控环境运行受当时上游 429 限流与单次随机性影响，未形成可跨版本横向对比的标准化评测表）均**不在此编造统计口径**，留待后续在 `design/experiments/` 中规范沉淀。
