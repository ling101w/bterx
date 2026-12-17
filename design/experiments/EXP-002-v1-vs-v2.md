# EXP-002 对照实验：`v1` vs `v2`

- **实验状态**：单元测试与部署验证已完成；**端到端 SRC 实战对照评测待执行**
- **对照组**：Tag `v1`（`05c3522`）
- **实验组**：Tag `v2`（`871269a`，当前运行于 `127.0.0.1:8787`）
- **关联变更 / 决策**：[CHG-002-v2-reviewer-budget-dreamer.md](../changes/CHG-002-v2-reviewer-budget-dreamer.md) · [ADR-005.md](../decisions/ADR-005.md)

## 1. 已实测的确定性工程指标（真实测试与 PG 验证）

| 指标 | `v1` | `v2` | 实测变化 |
|---|---|---|---|
| Planner / Worker 在役工具清理 | 仍绑定 `update_workpad`、`get_worker_workpad`，Planner 自持 `prove_goal` | `WORKPAD` 2 个工具解绑清零；`prove_goal` 移交独立 `reviewer`，Planner 仅持 `request_goal_review` | 职责解耦 + 减少 2 个冗余工具 |
| Planner 系统提示词长度 | ≤ 2,200 runes | ≤ 2,200 runes（`TestSRCPlannerUnifiedContractAndNoTodoWrite` PASS） | 持平 |
| 新增与回归 `-race` 单测 | V1 全绿 | V2 全部新增用例 + 回归用例 PASS（无竞态） | 通过 |

## 2. 端到端 SRC 实战结果对比表（对应 PRD 3 项成功指标 · 待实测）

| SRC 实战指标 | `v1` 实测 | `v2` 实测 | 结论备注 |
|---|---|---|---|
| 真实有效高/中危漏洞数（及误报/重洞数） | 待实测 | 待实测 | 重点观察关任务 Reviewer 是否拦住偷懒早停与凑数结案 |
| 完成最终目标的总耗时与总花费 | 待实测 | 待实测 | 观察预算放宽 + Reviewer 额外耗时成本 |
| 长任务端到端自治度（人工救火/纠偏次数） | 待实测 | 待实测 | |

## 3. V2 专项工程诊断表（验证 H5 ~ H8 · 待实测）

| 诊断项 | 验证假设 | `v2` 实测 |
|---|---|---|
| 独立结案 Reviewer 提审次数 / 通过数 / 驳回数 / 证据水位防拉锯拦截次数 | H5（独立结案把关有效性） | 待实测 |
| Planner 显式传 `tool_budget` 比例与合理性分布 | H6（Planner 自主预算） | 待实测 |
| 退役 `WORKPAD.json` 后长跑意图是否出现上下文衔接缺口 | H7（退役 WORKPAD 无损） | 待实测 |
| 增强 Dreamer 新增 3 类提案（子域迁移/缺口诊断/卡点破局）采纳率 | H8（增强 Dreamer 收益） | 待实测 |
| Goals 调用 `batch_import_scope(exclude_hosts)` 排除禁止域准确率 | Goals 小工具化 | 待实测 |
