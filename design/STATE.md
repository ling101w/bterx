# BTERX 项目当前状态（baseline）

- **当前版本标签**：`baseline`（参考 Ncode 修改前，源码基线 `2898940`）
- **基线建立日期**：2026-12-16

## 1. 当前阶段

已完成 SRC 调度重构、Pi 原生运行时与本地 Go LLM 代理并发闸门、提示词瘦身（Planner ≤2,200 字符）、零工具 `planner_memo`、≥15 主机自动预入资产与信号感知智能摘要，作为后续架构演进的冻结基准版本。

## 2. 本基线已知痛点（下一版本 V1 待解决）

1. **纯墙钟预算易腰斩有效探测**：慢思考模型或偶发 429 重试消耗墙钟后，Worker 可能在工具没调几次时被迫超时收尾。
2. **Planner 巡检依赖翻图**：`running_intents` 没有 Worker 当前一步的进展摘要与最近工具名，Planner 常多调一次 `get_worker_trace`。
3. **重型工具 Schema 偏肥**：`insert_assets` / `add_intent` / `update_workpad` / `get_worker_workpad` / `report_finding` 5 个高频工具在 PG 中合计占 **13,283 字节**，每轮固定消耗前缀 Token。
4. **同资产跨轮缺少轻量简报与换面纪律**：同资产开第 2 轮新意图时，缺少文件级交接记忆与强制避重换面引导。
5. **长跑 Worker 缺少实时时间感知**：Pi 工具返回无实时时钟戳，长会话偶发时间幻觉。
6. **服务重启粗暴重置孤儿意图**：`ResetRunningIntents()` 无差别将所有残留 `running` 回退 `open`，导致崩溃前已产出事实/漏洞的意图重复执行。

## 3. 已确认的历史遗留问题

- 仓库内存在 3 个历史无关单测失败：`TestCaptureApprovalLifecycle`、`TestGraphOverviewExpandsAssociatedCompanyScope`、`TestFindingWorkflowAutoHintToPlannerAndSetting`。
- 原 `docs/` 目录多份文档滞后于代码实现（详见 [ARCHITECTURE.md](ARCHITECTURE.md) 第 5 节）。

## 4. 暂时不要重新尝试的方案

- 重新引入 `triage_assets` S/A/B/C 前置评级漏斗（已在 `2bc964a` 退场）。
- 重新给 Planner 绑定 `update_playbook` 独立工具（已由零工具 `<planner_memo>` 替代，`0efa4be`）。
- 默认自动将离线机理卡/资产备注灌入 Worker System Prompt（保持 Pull-First 按需检索，`7401f62`）。
- 把 `verify_poc` 放回一线 Worker 做入库硬阻塞（保持优先入库 + 下游验真，`68c82e8`）。
- 编译部署 `artex` 时省略 `-tags embedui`（会导致 WebUI 根路径 404）。

## 5. 下一步计划

借鉴 `N0b1e6/Ncode` 的低损耗机制，针对上述 6 项基线痛点实施 V1 升级（见后续 `CHG-001` 与 `ADR-004`）。
