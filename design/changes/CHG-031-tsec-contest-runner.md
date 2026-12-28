# CHG-031：新增竞赛特化纯外层 Python 调度器（TSecBench · 零侵入 `zhixu` 核心）

- **日期**：2026-12-28
- **分支**：`feat/contest-tsec-runner`（基于 `main` @ `21387a6`）
- **用户原始需求**：
  > 「我不想改我这个zhixu的架构，我只想在外面写，模仿他这样写一个调度器 只想要把报告 审批护栏这些都关了」「面向竞赛规则的调度策略 和 三路旁路 Flag 收割与秒级早停 这个找 flag 的这个策略 给我收敛成一个方案」「加加加吧 python 吧 开个新分支 github 的 就写是竞赛特化」

---

## 一、背景与设计目标

在不修改 `zhixu` 任何核心 Go 后端、数据库 Schema、Prompt 模板或 WebUI 的前提下，在外层目录 `contest/tsec_runner/` 新增一套纯 Python 标准库（零第三方依赖）的 TSecBench 竞赛特化托管调度器，补齐高节奏多题限时赛制下的四大能力：

1. **零侵入竞赛静音 & 退出还原**：通过 `zhixu` 现有 REST API 在启动前拍快照并关闭审批护栏、Reporter 等自定义后置触发器与 MITM/自动标题/异步验真/推送等后台开销，退出或收到 `SIGINT`/`SIGTERM` 时自动还原原配置（对 Worker 系统提示词 0 字符干扰）。
2. **面向竞赛规则的四段式组合调度（Sweep → Partial → Retry → Overtime）**：支持 `8h`（TSecBench v2 50 题 100 Flag）与 `45m`（托管短测）双预设；首轮强制广扫吃满简单/中等题，随后优先续跑已出部分 Flag 的多 Flag 题，每轮必销毁旧靶场重建干净容器，并通过 `zhixu` 原生 `source_task_ids` 继承上轮 PG 情报；后期重试自动循环轮换 `ZHIXU_STRONG_LLM_PROFILE_IDS` 领衔模型（`TSEC_ROTATE_STRONG_PROFILES=1`）；全题均达 `max_attempts` 后只要评测时间窗仍有余量（`TSEC_OVERTIME_CONTINUE=1`），自动顺延 P3 加时轮次不提前交卷、不空槽，并默认清空历史继承包袱（`TSEC_OVERTIME_FRESH_EYES=1`）换新脑子破局；建任务显式传 `seed_first_intent=true`、`coverage_enabled=false`、`isolate_assets=true`；遇平台 `max active` 自动回退并发水位且不扣 `attempt`。
3. **三路旁路 Flag 收割 + 平台回执 + 秒级早停**：并发采集路 1（`findings`/assistant 文本/`flags.txt`）、路 2（SSE `/api/exploration/activity/stream?live=1` 及 `/activity/{seq}` 懒拉取）、路 3（`.tool-results/` & `cmd-output/` 增量字节尾扫，彻底规避大输出截断盲区）；多层解码（URL 单/双次、HTML、JSON `\u007b`/`\u007d`）+ 双黑名单 + 分级限流提交（高分快车道实时提交，中低分轮末补刀池）；平台全中即调 `POST /api/tasks/{id}/control` (`pause`) 原子停 Worker 并关靶场；多 Flag 题提前 `done` 且剩余时间充裕时经 `POST /api/tasks/{id}/goals` 复活续挖。
4. **凭据严格隔离**：`BENCHMARK_TOKEN` 仅存在于外层调度器进程中，绝不透传给 `zhixu` 或其 Worker 子进程。

---

## 二、新增与修改文件清单

| 文件 | 说明 |
|---|---|
| `contest/__init__.py`、`contest/tsec_runner/__init__.py` | 外层竞赛特化包入口 |
| `contest/tsec_runner/config.py` | 环境变量加载、`8h`/`45m` 双赛制预设与脱敏配置摘要 |
| `contest/tsec_runner/tsec_api.py` | 纯标准库 TSecBench OpenAPI 客户端（指数退避重试、`max_active`/`task_ended`/`duplicate` 语义识别） |
| `contest/tsec_runner/zhixu_api.py` | 纯标准库 `zhixu` REST/SSE 客户端 + `ContestMuteGuard`（快照备份、关拦截/裁判/Reporter/副业、退出还原） |
| `contest/tsec_runner/flags.py` | 三路 Flag 提取、多层解码、双黑名单、打分与 `DiskArtifactTailer`（300B 边界重叠增量尾扫） |
| `contest/tsec_runner/runner.py` | `Sweep → Partial → Retry → Overtime` 并发调度器、强模型循环轮换与加时清零重审、`AttemptHarvester` 分级提交与秒级早停、`summary.json` 汇总 |
| `contest/tsec_runner/__main__.py` | CLI 入口（支持 `--env-file`/`--preset`/`--workers`/`--minutes`/`--only`/`--skip`/`--no-mute`/`--no-restore`/`--dry-run`） |
| `contest/tsec_runner/.env.example`、`contest/tsec_runner/README.md` | 配置模板与中文使用说明 |
| `contest/tsec_runner/tests/test_runner.py` | 纯离线单元测试与本地双 Mock HTTP/SSE 端到端集成测试（14 个用例） |
| `.gitignore` | 忽略 `/contest/tsec_runs/` 与 `/contest/tsec_runner/.env`，防止误提交运行产物或凭据 |

---

## 三、架构影响与不变量核查

- **对 `zhixu` 核心代码改动**：**0 行**（未修改 Go 后端、PG Schema、内置 Prompt、工具契约或 WebUI）。
- **不变量核查**：`INV-001` ~ `INV-014` 全部不受影响并严格遵守（特别是 `INV-007` 密钥隔离：`BENCHMARK_TOKEN` 不进入 `zhixu` 请求与子进程）。

---

## 四、验证记录

| 检查项 | 真实命令与结果 | 验证状态 |
|---|---|---|
| Python 单元测试 + 双 Mock HTTP/SSE/磁盘端到端测试 | `python3 -m unittest discover -s contest/tsec_runner/tests -v`：`Ran 14 tests in 9.957s` **OK**（覆盖多层解码与黑名单、分块边界磁盘尾扫、8h/45m 预算与四段优先级、强模型轮换与 P3 加时顺延/清零重审、静音初始化与退出还原、三路旁路收割/秒停/早停复活/跨轮 `source_task_ids` 继承、分级限流防刷、零 `BENCHMARK_TOKEN` 泄露、`max_active` 与 `task_ended` 熔断） | `已通过测试` |
| CLI 入口参数解析冒烟 | `python3 -m contest.tsec_runner --help`：退出码 `0` | `已通过测试` |
| 蓝旭 XBOW `#81272` 线上实跑 | 独立实例 `18939` + OpenVPN 首程 `4h51m` 解出 `98/104` 题（三路旁路 SSE 秒停稳定生效；暴露出 `max_attempts=5` 提前交卷问题，已由本次 P3 加时顺延 + 强模型轮换修复） | `已通过测试`（旧版主程） / `尚未验证`（新版 P3 加时逻辑） |

---

## 五、回退方案

直接删除分支或 `git revert <commit>` 即可完全移除 `contest/tsec_runner/`，对 `zhixu` 主线零残留。
