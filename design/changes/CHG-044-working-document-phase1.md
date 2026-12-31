# CHG-044：Working Document 独立模块 Phase 1（已实测否决并干净回退）

- **日期**：2026-12-30（2026-12-31 经 `EXP-003`/`EXP-003b` 实测否决并全量回退至 `CHG-043` 基线）
- **状态**：**已回退淘汰（代码、单测与 2 张 PG 表已完全移除，零残留）**
- **分支**：`main`
- **关联决策与实验**：[ADR-008](../decisions/ADR-008.md) · [EXP-003](../experiments/EXP-003-working-doc-2x2.md)
- **原始需求**：在现有 Exploration Graph 之上引入独立、可单变量验证的 **Working Document** 认知层（Phase 1，暂不改前端、暂不联动 Dreamer/Challenger、暂不瘦身 `compactOverview`），落地 4 项评审拍板要求：① 单工具 `update_working_doc`；② 业务 `Status` 与数据 `Validity` 正交分离；③ `Storage / Working Set / Context` 三层容量分离（绝不因渲染预算迫使模型删改有效知识）；④ 防止 `Understanding` 退化为过程流水账，并补齐完整 2×2（A/B/C/D）失忆对照实验开关。

---

## 一、实现明细

1. **PG 极简存储与事务级真值维护（`db/schema.sql`、`db/working_doc.go`、`db/supervisor.go`、`db/graph_upgrades.go`）**：
   - 新增 2 张零破坏表（`CREATE TABLE IF NOT EXISTS`）：`task_working_docs`（乐观锁 `revision` + `graph_seq`）与 `working_doc_entries`（`section` / 正交 `status` / 正交 `validity` / `summary` / `body` JSONB / `ref_node_ids BIGINT[]` + `GIN` 索引 / `stale_reason`），Schema 增至 `71` 表；
   - `PatchWorkingDocument` 支持 4 种原子操作（`upsert` / `set_status` / `ack_valid` / `archive`）、乐观锁冲突报错（`ErrWorkingDocRevisionConflict`）、本任务 `ref_node_ids` 真存在校验、拒绝将 `needs_review`/`stale` 误填进业务 `status`、无破坏性存储上限，并对 `understanding` 流水账写法返回非阻塞警告；
   - 在 `RetractFact`、`SupersedeFacts` 与 `SupersedeFactStandalone` 同一 PG 事务内调用 `markWorkingDocStaleByNodeTx()`，经 `GIN` 索引反查 `ref_node_ids @> ARRAY[nodeID]`，**仅翻 `validity='needs_review'` 并写入 `stale_reason`，完整保留原业务 `status`**（如 `parked` 仍保持 `parked`）。
2. **三层渲染器、单工具与 2×2 对照基建（`agent/working_doc.go`、`agent/tools.go`、`agent/planner_policy.go`、`agent/planner.go`）**：
   - `RenderWorkingDocumentContext` 按字符预算（默认 `2600` runes，显式按 rune 计量）分级投影：Tier 1（`validity != 'valid'`）强制完整渲染；Tier 2（活跃工作集）按优先级渲染；Tier 3（已关闭与超预算条目）自动折为紧凑 1 行 `[索引]`，Storage 零丢失；
   - 新增单写工具 `update_working_doc`（归属 `AuthorityEvidenceRevision`，守 `INV-001`；`plannerRoundPolicy` 限制单轮最多调用 2 次支持 1 次冲突重试）；
   - 双正交实验开关（零代码改动即可跑 2×2 矩阵）：
     - `ARTEX_WORKING_DOC=1`：开启 Working Document（默认关闭 `0`，关闭时通过 `DropWorkingDocTool` 从 Planner 工具集剔除且完全走原 `PLANNER_MEMO.md`，确保 A/C 组逐字节不变）；开启时经 `AdaptPlannerSystemForWorkingDoc` 移除系统提示词中的旧 `<planner_memo>` / `PARKED:` 文本规约并彻底停用 `PLANNER_MEMO.md` 读写，同时 `PatchWorkingDocument` 对 `decision(parked)` 缺 `reopen_when` 返回非阻塞提醒并对旧式 `唤醒词:` 文本提供自动兜底提取；
     - `ARTEX_PLANNER_COLD_HANDOFF_EVERY=N`：每 N 轮走 `coldHandoffOverview()` 折叠历史探索流水仅留实时运行态，供 C/D 组量化“无历史记忆新 Planner 接手恢复成本”。
3. **引擎接线（`server/task_llm.go`、`server/manager.go`、`server/engine.go`、`server/challenger.go`）**：
   - `server/task_llm.go` 将 `s.m.pg` 注入 `Planner.SetWorkingDocStore`；
   - `server/engine.go` 在 `ARTEX_WORKING_DOC=1` 时优先用 `ListWorkingDocParkedDecisions` 匹配 `decision(parked).reopen_when` 触发 `revisit_triggered` 唤醒；
   - `server/manager.go` 新增 `NotifyDocReviewRequired`，`server/challenger.go` 在 Challenger 淘汰节点导致工作文档出现 `needs_review` 时主动向 Planner 派发 `doc_review_required` 触发事件。

---

## 二、测试与真实验证记录

| 检查项 | 真实命令 | 结果 | 状态层级 |
|---|---|---|---|
| 双平台静态检查 | `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...` | 0 错误、0 警告 | `已通过测试` |
| Working Document 专项 `-race` 测试 | `ARTEX_PG_DSN=... go test -v -race -count=1 -run 'TestWorkingDoc' ./db ./agent` | 4/4 用例 PASS（正交 Status/Validity、Retract/Supersede 自动标脏、无上限存储、三层渲染预算、工具与政策上限、冷交接视图） | `已通过测试` |
| 核心包 `-race` 回归 | `ARTEX_PG_DSN=... go test -p 1 -race -count=1 ./db ./agent ./server` + 复测 `TestCoreTaskLifecyclePG` | `db` 40.6s PASS、`agent` 19.1s PASS、`server` 全通（首次全量并发下 `TestCoreTaskLifecyclePG` 3.0s 异步轮询临界超时，复测 2.73s PASS） | `已通过测试` |
| `INV-012` 双平台 `-tags embedui` + HTTP 200 冒烟 | `go build -trimpath -tags embedui ./cmd/artex`（macOS + Linux amd64）+ 临时 PG 启动 | `GET / => HTTP 200`、`GET /api/health => HTTP 200` | `已通过测试` |
| `EXP-003` 首轮 2×2 实跑对照（A/B/C/D × 4 题） | 蓝旭隔离实例 `18939` + `zhixu_exp003` 16 场独立运行（每组重置容器并注新 Flag） | 4 组均解出 `2/4`；`update_working_doc` 8 次 0 错，Planner Token 增量仅 `+1.3%`，Arm D 在硬题 `SU_jdbc-master` 拿下全场最高 5 条 Finding；18 分钟单目标短程下 `COLD=5` 仅各触发 1 次冷交接，长程多轮压测待 `EXP-003b` 补齐 | `已通过完整评测`（工程）/ `尚未验证`（长程失忆收益） |

---

## 三、不变量核查与回退方式

- `INV-001` / `INV-004` / `INV-007` / `INV-008` / `INV-012` / `INV-014` 全部满足；`plannerDefaultTmpl` 保持未改且远低于 2,200 rune 红线。
- **回退方式**：默认 `ARTEX_WORKING_DOC=0` 即 100% 退回原有 `PLANNER_MEMO.md` 路径；两张新增 PG 表零破坏，无需回滚 Schema。
