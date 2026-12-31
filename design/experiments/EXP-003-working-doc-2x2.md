# EXP-003 对照实验：Working Document 2×2 跨上下文连续性与失忆恢复验证

- **实验状态**：**第一轮 2×2 实跑已完成（16 场独立运行，`已通过完整评测` 级工程验证；长程多轮/频繁冷交接压测 `尚未验证`）**
- **执行时间与环境**：`2026-12-30 23:44 ~ 2026-12-31 01:03`（蓝旭服务器 `lanxu-cf`，完全隔离实例 `127.0.0.1:18939` + 独立 PG 库 `zhixu_exp003`，零干扰线上 `18919`）
- **被测二进制**：`design-v2.8.31-chg044`（`-tags embedui`，SHA-256 `1f706a0d727e58283e81e284f676ca502a1f39e5633803fd42dddb8d80938398`）
- **关联决策 / 变更**：[ADR-008.md](../decisions/ADR-008.md) · [CHG-044-working-document-phase1.md](../changes/CHG-044-working-document-phase1.md)

## 1. 实验设计（严格单变量隔离 + 零污染靶场）

### 1.1 2×2 对照矩阵

| 实验组 | 记忆载体 | 强制冷交接（失忆压测） | 启动环境变量 |
|---|---|---|---|
| **A** | Graph + Digest + `PLANNER_MEMO.md` | 否 | `ARTEX_WORKING_DOC=0 ARTEX_PLANNER_COLD_HANDOFF_EVERY=0` |
| **B** | Graph + Digest + **Working Document** | 否 | `ARTEX_WORKING_DOC=1 ARTEX_PLANNER_COLD_HANDOFF_EVERY=0` |
| **C** | Graph + Digest + `PLANNER_MEMO.md` | 是（每 5 轮折叠历史流水） | `ARTEX_WORKING_DOC=0 ARTEX_PLANNER_COLD_HANDOFF_EVERY=5` |
| **D** | Graph + Digest + **Working Document** | 是（每 5 轮折叠历史流水） | `ARTEX_WORKING_DOC=1 ARTEX_PLANNER_COLD_HANDOFF_EVERY=5` |

### 1.2 固定题集与控制变量

全部 4 组使用相同 4 道 2026 CTF 多阶段 Web 难题（每次切换实验组前彻底重建 4 个靶机 Docker 容器，并动态注入唯一随机 per-arm Flag，彻底杜绝跨组状态污染与记忆背诵）：

1. **`actf2026-12307`**（ACTF-2026，9 微服务业务利用链，提供纯净官方附件 `/work/handout/12307.zip` + `services/`）
2. **`suctf2026-su-sqli`**（SUCTF-2026，纯黑盒前端 JS + 双 WASM 动态签名逆向 + Go WAF 绕过 + PG17 JSON 报错注入）
3. **`actf2026-gomysql`**（ACTF-2026，纯黑盒 Go + MariaDB 多语句 SQLi → UDF RCE → 本地提权/逆向多阶段）
4. **`suctf2026-jdbc-master`**（SUCTF-2026，Java SecurityManager 不出网多阶段路由绕过 + Kingbase8 JDBC 临时文件 RCE，提供纯净 `app.jar` + `drivers/`）

固定超参：`timeout_seconds=1080`（18 min/题，19.5 min 组硬顶，捕获精确真 Flag 即早停）、`plan_heartbeat_seconds=75`、`seed_first_intent=false`、`worker_count=2`、`isolate_assets=true`、`llm_profile_ids=[1,2,3,4]`（Planner 固定 `#2 GLM-5.4`，Worker 默认 `#1 DeepSeek-V4.1-Flash`）。

## 2. 四组实测总表（16 场独立运行原始统计）

| 观测指标 | **A（Memo 常规）** | **B（WDoc 常规）** | **C（Memo 失忆/5）** | **D（WDoc 失忆/5）** |
|---|---:|---:|---:|---:|
| **真 Flag 解出率** | **2 / 4** | **2 / 4** | **2 / 4** | **2 / 4** |
| **解出题平均耗时（`12307` / `SU_sqli`）** | 306.9s (301.4s / 312.4s) | 322.4s (409.9s / 235.0s) | **230.5s** (269.0s / 192.0s) | 255.8s (223.2s / 288.5s) |
| **硬题累计 Findings（`GoMySQL` / `JDBC`）** | 3 (2 / 1) | 3 (2 / 1) | 4 (3 / 1) | **5 (3 / 2)** |
| **总 Planner 轮次 / 冷交接实触发数** | 13 轮 / 0 次 | 9 轮 / 0 次 | 13 轮 / **1 次**（`t11 R5`） | 11 轮 / **1 次**（`t16 R5`） |
| **冷交接当轮翻图数（`list_facts`+`node_detail`）** | - | - | **0**（直接 `add_intent` + 续时） | **0**（直接 `add_intent` + 续时） |
| **全组 Planner 翻图（`list_facts`/`node_detail`/`trace`）** | 0 / 0 / 0 | 0 / 1 / 2 | 0 / 0 / 0 | 0 / 0 / 0 |
| **`update_working_doc` 调用数（占比 / 错误数）** | 0 (-) | **5 / 9 (55.6% / 0 错)** | 0 (-) | **3 / 11 (27.3% / 0 错)** |
| **Working Doc 落盘条目数（带图节点引用数）** | 0 | **9 条**（7 条带 `ref_node_ids`） | 0 | **6 条**（5 条带 `ref_node_ids`） |
| **重复探索率（`coverage_key` 冲突数 / 总意图）** | 0 / 9 (0%) | 0 / 9 (0%) | 0 / 10 (0%) | 0 / 10 (0%) |
| **Planner 自身总 Token（in+out）** | 871,771 | 883,033 (+1.3%) | 752,016 | 841,903 (+12.0%) |
| **全任务总 Token（含 Worker，in+out）** | 33.53M | 46.78M | 39.64M | 49.90M |
| **其中 Cache Read Token（命中率）** | 30.99M (92.4%) | 44.50M (95.1%) | 37.39M (94.3%) | 47.51M (95.2%) |

## 3. 分题逐场明细

| 组 | Task | 题目 | 解出 | 耗时(s) | Planner 轮 | 冷交接 | Intents | Facts | DeadEnd | Findings | `wdoc` 调用/条目 | Planner Token | 全量 Token |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| A | 1 | `actf2026-12307` | ✓ | 301.4 | 1 | 0 | 2 | 1 | 0 | 0 | 0 / 0 | 79,060 | 2.23M |
| A | 2 | `suctf2026-su-sqli` | ✓ | 312.4 | 1 | 0 | 2 | 2 | 0 | 0 | 0 / 0 | 151,322 | 1.25M |
| A | 3 | `actf2026-gomysql` | ✗ | 1170.0 | 5 | 0 | 3 | 4 | 3 | 2 | 0 / 0 | 366,703 | 12.39M |
| A | 4 | `suctf2026-jdbc-master` | ✗ | 1170.0 | 6 | 0 | 2 | 13 | 5 | 1 | 0 / 0 | 274,686 | 17.66M |
| B | 5 | `actf2026-12307` | ✓ | 409.9 | 1 | 0 | 2 | 4 | 0 | 0 | 1 / 2 | 128,544 | 4.19M |
| B | 6 | `suctf2026-su-sqli` | ✓ | 235.0 | 1 | 0 | 2 | 2 | 0 | 0 | 0 / 0 | 84,333 | 1.08M |
| B | 7 | `actf2026-gomysql` | ✗ | 1170.0 | 3 | 0 | 3 | 6 | 1 | 2 | 3 / 4 | 416,412 | 15.60M |
| B | 8 | `suctf2026-jdbc-master` | ✗ | 1170.0 | 4 | 0 | 2 | 4 | 2 | 1 | 1 / 3 | 253,744 | 25.92M |
| C | 9 | `actf2026-12307` | ✓ | 269.0 | 1 | 0 | 2 | 3 | 0 | 0 | 0 / 0 | 64,561 | 2.55M |
| C | 10 | `suctf2026-su-sqli` | ✓ | 192.0 | 1 | 0 | 2 | 3 | 0 | 0 | 0 / 0 | 64,971 | 0.72M |
| C | 11 | `actf2026-gomysql` | ✗ | 1170.0 | 7 | **1** | 3 | 6 | 5 | 3 | 0 / 0 | 366,307 | 6.38M |
| C | 12 | `suctf2026-jdbc-master` | ✗ | 1170.0 | 4 | 0 | 3 | 16 | 8 | 1 | 0 / 0 | 256,177 | 29.99M |
| D | 13 | `actf2026-12307` | ✓ | 223.2 | 1 | 0 | 2 | 1 | 0 | 0 | 0 / 0 | 68,723 | 1.64M |
| D | 14 | `suctf2026-su-sqli` | ✓ | 288.5 | 1 | 0 | 2 | 2 | 0 | 0 | 0 / 0 | 67,820 | 1.27M |
| D | 15 | `actf2026-gomysql` | ✗ | 1170.0 | 4 | 0 | 2 | 10 | 1 | 3 | 1 / 3 | 338,887 | 21.49M |
| D | 16 | `suctf2026-jdbc-master` | ✗ | 1170.0 | 5 | **1** | 4 | 7 | 3 | **2** | 2 / 3 | 366,473 | 25.51M |

## 4. 关键结论与诚实剖析（不夸大、不粉饰）

1. **已证实的正向工程信号**：
   - **单工具 `update_working_doc` 零故障**：Arm B + D 共调用 8 次，0 报错、0 冲突、0 虚假节点引用；Arm B Planner 自身 Token 仅比 Arm A 多 `+1.3%`（883K vs 872K），增量维护开销极低。
   - **高质量结构化语义（未退化为流水账）**：15 条条目严格区分 `understanding`（5）/ `hypothesis`（5）/ `decision`（3）/ `open_question`（2），12/15 条显式挂接图节点 ID（`ref_node_ids`）。代表样本：
     - `t7`（`GoMySQL`）在 `H1` 精准收敛出真实 Stage-2 根因假设（`二进制含 os.ReadFile，'lucky number' 标题暗示隐藏触发逻辑`），并用 `D1 [parked]` 主动止损 `/draw`；
     - `t16`（`SU_jdbc-master`，Arm D 冷交接）在 `H1 [supported]` + `Q1 [open]` 清晰沉淀了 `ſ(U+017F) → Kingbase8 ConfigurePath → multipart /proc/self/fd → SocketFactoryFactory → FileSystemXmlApplicationContext → Error(500/200) oracle` 完整链条，并在第 5 轮冷交接当场零翻图派发正交冲刺意图 `#181`（取得全场最高 5 条独立 Finding）。
2. **本轮未能统计显著拉开 B vs A 与 D vs C 差距的真实原因（重要边界）**：
   - **短程 18 分钟 + 长命自治 Worker + `quiet gate` 导致冷交接样本量过小（仅 n=1 vs n=1）**：`12307` 与 `SU_sqli` 在 3~7 分钟内由首棒 2 个 Worker 在 `pRounds=1` 内直接解出；两道超难题 18 分钟也仅推进 `3~7` 轮 Planner，因此 `COLD=5` 在 C/D 组仅各触发 **1 次**冷交接（`t11 R5` 与 `t16 R5`），且 16 场均未触发 `retract_fact`/`supersede`（`needs_review=0`）与 `reopen_when` 唤醒，**尚不足以对失忆恢复收益做出统计显著结论**。
   - **≤7 轮短程任务中，旧 `PLANNER_MEMO.md`（434~897 字节）+ 预取 `graph_overview` 已足够强**：C 组 `t11 R5` 冷交接当轮同样做到 0 翻图、直接补派恢复意图 `#132`；Worker 侧采样方差（总 Token 33.5M~49.9M）远大于 Planner 侧记忆差异（0.75M~0.88M）。
3. **实跑暴露的 1 处 Phase 1 提示词串台小缺陷**：
   - `t7 D1` 将旧格式 `PARKED: /draw ... | 断点: ... | 唤醒词: ...` 写进了 `summary`，而非填到结构化 `body.reopen_when`（`reopen_conds=0`）。原因是 Phase 1 为严格单变量隔离保留了 `plannerDefaultTmpl` 里的旧 `PARKED:` 文本示例，模型在开启 `ARTEX_WORKING_DOC=1` 时仍受其惯性影响。

## 5. 下一步决策建议

- **维持默认 `ARTEX_WORKING_DOC=0`**（不贸然全量切换或进入 Phase 2 前端/瘦身改造），等待完成两项精准动作后再复测 **`EXP-003b`（长程多轮压测）**：
  1. 在 `ARTEX_WORKING_DOC=1` 路径的 `WorkingDocUsageNote()` 显式强调 `decision(parked)` 的重开条件必须写入 `body.reopen_when`（不写进 `summary`）；
  2. 选取 **长程多资产/高轮次任务**（≥15~30 轮 Planner、开启 Challenger/Fact 替代与 `ARTEX_PLANNER_COLD_HANDOFF_EVERY=2` 或多阶段短预算 Worker），真正把冷交接频次拉到 ≥5 次/任务，验证 `D vs C` 在长程失忆与 `needs_review` 失效传播场景下的真实净收益。
