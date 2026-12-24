# CHG-006b `design-v2.8.0-6a2f16b` 审批冻结墙钟、不可伪造证据溯源、探索图 6 项治理、盲点破局官与共享离线知识库

- **日期**：2026-12-23 ~ 2026-12-24
- **类型**：纯 Go 自研重写 6 项核心治理与知识库能力（零 AGPL 代码）
- **基础版本**：`design-v2.7`（`6ae9e5d`）
- **提交范围**：`c39b7d3` ~ `6a2f16b`（分支 `fix/v2.6-hardening-and-cleanup`，蓝旭主入口 `18919` 当前运行基线）
- **关联不变量**：`INV-001`、`INV-002`、`INV-004`、`INV-006`、`INV-008`、`INV-009`

## 1. 六项核心落地能力

1. **审批冻结墙钟**（`c39b7d3`，[intercept/intercept.go](../../intercept/intercept.go)、[agent/worker_pi.go](../../agent/worker_pi.go)）：`PreToolUse` 等待人工审批期间自动暂停扣除 Worker 墙钟预算（上限 30m），不再因人工审批延迟误杀在跑意图。
2. **不可伪造证据溯源**（`c39b7d3`，[agent/artifact_registry.go](../../agent/artifact_registry.go)）：宿主机为每次真实工具输出签发带随机 Nonce 的 `artifact_id` 并强校验 `traffic_id`，`report_finding` / `record_fact` 必须实引本轮真实输出，拦截模型口头编造证据。
3. **探索图 6 项治理**（`6a2f16b`，[db/exploration.go](../../db/exploration.go)、[agent/tools.go](../../agent/tools.go)）：全生命周期 `coverage_key` 去重（带 `reopen_reason` + 新上游证据重开）、`expected_observable`/`stop_condition` 语义契约、`dead_end` 独立节点隔离、`supersedes` 因果替换边、`graph_seq` 增量投喂与 24 KB 有界分页查询。
4. **一手证据透视 + 盲点破局官**（`6a2f16b`，[agent/challenger.go](../../agent/challenger.go)、[server/challenger.go](../../server/challenger.go)）：新增 `peek_intent_evidence`（8 KB 直读原始命令与 `.tool-results/`）；连续 ≥3 条停滞意图（`barren_streak >= 3`）自动触发单飞盲点破局官，硬守门“先看原始证据才能 `supersede_fact`”，配套 `challenge_fact` 轻复核并新开 1~2 条正交破局意图（与 Verifier 互斥、与 Dreamer 互补）。
5. **宿主机共享离线知识库 + 秒级索引**（`6a2f16b`，[cmd/kb-sync/](../../cmd/kb-sync/main.go)、[agent/kb_index.go](../../agent/kb_index.go)）：`git sparse-checkout` 去二进制稀疏同步公开安全参考库（15,452~16,628 篇仅占 ~91 MB）、`KNOWLEDGE_INDEX.txt` mtime 毫秒缓存、容器 `/opt/knowledge/*:ro` 只读共享挂载，以及系统设置页热配与一键重建索引（`POST /api/settings/kb-reindex`）。
6. **确认漏洞动态脱敏经验沉淀**（`6a2f16b`，[agent/kb_distill.go](../../agent/kb_distill.go)）：漏洞 `confirmed` 后自动回溯因果链并脱敏域名/IP/JWT/Cookie/Token，生成 `scope: generic` 通用机理卡写入 `knowledge/learned/` 并刷新索引。

## 2. 部署状态

- `design-v2.8.0-6a2f16b` 已通过全量 `-race` 测试并稳定部署在蓝旭主入口 `https://artex.nenuctf.pw`（`100.64.0.35:18919`）。
