# ZHIXU 竞赛特化外层调度器（TSecBench）

纯 Python 标准库（Python 3.10+，**零第三方依赖**）实现的外层竞赛调度器，**零改动 `zhixu` 核心架构**，通过 `zhixu` 现有 REST/SSE API 驱动全流程。

## 核心能力

1. **竞赛静音初始化 & 退出自动还原（0 Worker 提示词干扰）**
   - 启动时对原配置拍快照（同时落盘 `zhixu_settings_backup.json`），自动关闭：
     - **审批护栏**：`PUT /api/intercept/tool-config`（`enabled_tools: []`）+ `PUT /api/intercept/judge`（`enabled: false`）；
     - **下游报告**：`PATCH /api/triggers/{id}` 关闭 `reporter` 等自定义 Agent 的触发器；
     - **后台副业**：`PUT /api/settings` 关闭 `auto_verify_findings`、`traffic_capture`、`worker_full_mitm_capture`、`task_auto_title_enabled`、`task_concurrency_enabled`、`notify_enabled`。
   - 结束或收到 `SIGINT`/`SIGTERM` 时自动恢复原配置。

2. **面向竞赛规则的四段式调度（Sweep → Partial → Retry → Overtime）**
   - **P0 首轮广扫（Sweep）**：优先扫完所有未碰过的题（8h 档 `4~7 min`，45m 档 `2.5~4.5 min`），吃满简单/中等题；
   - **P1 半成品追击（Partial）**：`0 < accepted < total` 的多 Flag 题最优先续跑；
   - **P2 轮转攻坚（Retry）**：每轮结束必关容器、下轮开**全新干净靶场**，并通过 `zhixu` 原生 `source_task_ids` 继承上轮 PG 黑板情报；第 3 轮起时间盒自动放大 `1.35x` 并按轮次**循环轮换 `ZHIXU_STRONG_LLM_PROFILE_IDS` 领衔模型**（避免同一模型连撞死胡同）；
   - **P3 加时兜底（Overtime）**：全题均达 `max_attempts` 后只要评测时间窗仍有余量（`TSEC_OVERTIME_CONTINUE=1`），自动顺延加时轮次不提前交卷、不空槽，并默认清空历史继承包袱（`TSEC_OVERTIME_FRESH_EYES=1`）换新领衔模型破局；
   - 自动传 `seed_first_intent: true`（多端口题也跳过首轮 Planner 直接开打）与 `coverage_enabled: false`、`isolate_assets: true`；
   - 感知平台 `max active` 自动回退并发水位且不消耗该题 `attempt`。

3. **三路旁路 Flag 收割 + 平台回执 + 秒级早停**
   - **路 1（高置信 `+4`）**：`GET /api/exploration/findings` + SSE `result`/`text` + `flags.txt`；
   - **路 2（实时流 `+2`）**：`GET /api/exploration/activity/stream?live=1`（<200ms），缺 `detail` 时按 `seq` 补拉；
   - **路 3（无截断 `+1`）**：按字节偏移增量尾扫 `<ZHIXU_WORK_DIR>/tasks/<id>/i*/.tool-results/` 与 `cmd-output/`；
   - 多层解码（URL 1x/2x、HTML、JSON `\u007b`/`\u007d`）+ 双黑名单过滤 + 分级限流提交（高分快车道实时提，中低分轮末补刀池）；
   - 平台确认全中 → 立刻 `POST /api/tasks/{id}/control` (`pause`) 原子停 Worker + `close_challenge` 释放槽位；若多 Flag 题提前 `done` 且仍有剩余时间，通过 `POST /api/tasks/{id}/goals` 复活续挖。

## 快速使用

```bash
# 1. 准备环境变量（先确保 zhixu 已启动，且所用 LLM Profile 的 max_concurrency >= 6~8）
cp contest/tsec_runner/.env.example contest/tsec_runner/.env
# 编辑 contest/tsec_runner/.env 填入 BENCHMARK_TOKEN / ZHIXU_PASSWORD / ZHIXU_WORK_DIR

# 2. 先 dry-run 检查题目列表与平台连通性
python3 -m contest.tsec_runner --env-file contest/tsec_runner/.env --dry-run

# 3. 运行 8 小时 TSecBench v2 完整评测
python3 -m contest.tsec_runner --env-file contest/tsec_runner/.env --preset 8h

# 或 45 分钟短测
python3 -m contest.tsec_runner --env-file contest/tsec_runner/.env --preset 45m
```

## 运行单元测试

```bash
python3 -m unittest discover -s contest/tsec_runner/tests -v
```
