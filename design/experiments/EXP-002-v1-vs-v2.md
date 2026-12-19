# EXP-002 对照实验：`v1` vs `v2`

- **实验状态**：`v2.1` 已完成 15 小时真实过夜长跑观测并据此产出 `v2.2` 修复；**跨版本同目标对照评测仍待补全**
- **对照组**：Tag `v1`（`05c3522`）
- **实验组**：Tag `v2.1`（`52920af` 15h 过夜实测）→ Tag `v2.2`（基于实测修复上线）
- **关联变更 / 决策**：[CHG-002-v2-reviewer-budget-dreamer.md](../changes/CHG-002-v2-reviewer-budget-dreamer.md) · [CHG-003-v2.2-overnight-fixes.md](../changes/CHG-003-v2.2-overnight-fixes.md) · [ADR-005.md](../decisions/ADR-005.md) · [ADR-006.md](../decisions/ADR-006.md)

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

## 3. V2.1 15 小时真实过夜长跑观测与 V2.2 修正结果（`artex.nenuctf.pw` Task #34）

| 诊断项 | 验证假设 | `v2.1` 15h 真实实测 | `v2.2` 处置 |
|---|---|---|---|
| 独立结案 Reviewer 表现 | H5（独立把关有效性） | **证伪**：8 次提审全撞 16 轮预算未裁决（`prove_goal=0`、`reject_goal_review=0`），产生大量无效翻图 | 按 [ADR-006](../decisions/ADR-006.md) **正式退役**，交回 Planner `prove_goal` |
| Planner 显式传 `tool_budget` 比例与收尾率 | H6（Planner 自主预算） | **正向**：146/146（100%）自主填预算（`30~300`），144 条自然 `done`、**0 条 `exhausted`** | 保留 |
| 退役 `WORKPAD.json` 后长跑衔接 | H7（退役 WORKPAD 无损） | **正向**：`PLANNER_MEMO.md` 654B 三段清晰，`briefs/` 正常沉淀，零残余调用 | 清理 `settleWrapUpPrompt` 残留文案 |
| 增强 Dreamer 触发与提案采纳 | H8（增强 Dreamer 收益） | `v2.1` 15h 仅跑 1 次且 UTF-8 报错；`v2.2` 22h 触发 **70 次**且 0 UTF-8 报错，但 `MaxTokens=2048` 被思考模型截断 | `v2.3` 补 `Thinking:"disabled"` + `4096→8192` 阶梯，待观察提案产出 |
| 冷图后台压缩超时次数 | 工程诊断 | `v2.1` 15h 超时 12 次 → **`v2.2` 22h 降至 0 次** | 已验证解决 |
| 同源多别名拆洞现象 | 质量诊断 | 同源 IP（`31.222.67.112`）同成因被按 `ns1..ns6` 拆报 8~9 条 high | `v2.2` 提示词口径 + 非阻塞 `possible_same_origin_hint` |
