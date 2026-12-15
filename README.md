# BTERX


当前版本为 `0.3.27-opt.6-task-commander`：在 v0.3.27 基础上加入统一任务指挥官（Planner 集成主动模型分级 `pinned_profile_id`、L1 分层链路视图与墓碑、防早停校验、零成本运行期探针主动唤醒与去重、`retract_fact` 追加式证据修订历史与执行控制分离、默认关闭自动注入而坚持当前证据优先的按需检索），同时保留经验交付/采用追踪、可取消意图写入和后台分批删除。11月13日原始导入清单作为历史基线保留；当前代码继续维护。不包含生产数据库、任务报告、流量、模型密钥或已编译程序。上游代码及 AGPL-3.0 许可证保留；Go module路径保留原值。

- [当前架构与 Agent 职责](docs/architecture.md)
- [统一任务指挥官、模型分级与防黑板污染](docs/supervisor.md)
- [Planner 状态一致性与权限收紧](docs/planner-integrity.md)
- [Worker 运行时：按需留证代理、原生 pi 与机理知识库](docs/worker-runtime-and-mechanisms.md)
- [已部署优化、收益及限制](docs/optimizations.md)
- [模型在哪些位置受到约束](docs/model-constraints.md)
- [构建、扩展安装与验证](docs/setup.md)
- [v5交付、验证与发布](docs/memory-v5.md)

## 协作方式

```mermaid
flowchart TD
    U[用户目标、范围和约束] --> G[目标拆解]
    G --> P[Planner / 统一任务指挥官]
    P -->|默认档或 pinned_profile_id 升档| Q[意图队列]
    Q --> W["Worker 执行池（默认关闭自动注入，当前证据优先）"]
    W --> J[规则和模型工具审查]
    J --> X[工具执行]
    X --> W
    W -->|写入口防幻觉门禁| D[(事实、资产、发现和执行记录)]
    W -. 按需 kb_query / list_asset_notes .-> D
    W -. 零成本探针去重异常唤醒 .-> P
    D -->|L1 chain_view + 墓碑 + 实时指标| P
    P -. 执行控制: steer_work / kill_work .-> W
    P -. 证据修订: retract_fact 保留理由与历史 .-> D
    D -. 可选跨任务态势板 .-> R[Supervisor / 链路复盘]
    D --> RP[漏洞报告]
    RP --> C[经验整理]
    C --> K[(候选经验卡片)]
    P -. 按需 ask_experience .-> E[经验检索 Agent]
    E --> K
    E -. 来源、适用/失效条件与限制 .-> P
```

单任务内由升级后的 Planner 统筹规划与调度：
- **执行控制与证据修订分离**：`steer_work` / `kill_work` 仅管执行；`retract_fact` 只修订证据状态（`disputed`/`retracted`），追加不可覆盖的 `retraction_history` 理由与历史、绝不当删除键，默认不隐式终止下游执行（返回受影响的下游意图由协调者显式决定）。
- **当前证据优先，默认关闭自动注入**：离线机理/避坑卡、历史经验与本任务资产备注均仅为查证提示（非事实、非授权、非验收标准），默认不自动注入 Worker 系统提示词，统一由 `ask_experience` / `kb_query` / `list_asset_notes` 按需检索；卡片携带来源、适用条件与失效条件，跨项目读取需显式作用域权限，不按同名对象串任务。
- **事件幂等、终态保护与连续失败明确暂停**：零成本探针异常与运行事件按稳定键幂等去重防重复派单；任务中断/进入终态后的迟到结果不改变终态；协调者连续失败耗尽退避重试后明确暂停（`paused_by_coordinator_failure`）而非无声卡住。

## 当前实现的边界

程序会校验工具权限、记录归属、引用、版本、状态以及写入口的基本证据门槛（缺证据的高影响/`observed` 事实自动降级 `unverified`，支持协调者核查后 `retract_fact` 留痕修订状态），但仍没有对每个结论做全自动独立复现验真；`confirmed` 事实不等于已经过独立复测。完整 TMS、ALL/ANY 前置依赖、合成节点和独立 Linker Agent 仍是后续设计，不能当作已有能力。

## 快速构建

需要 Go（版本以 `go.mod` 为准）、Node.js 22 和 PostgreSQL；Python 经验扩展另需 Python 3.10+ 与 `psql`。

```bash
cd web
npm ci
npm run build:static
cd ..
mkdir -p server/webui/dist
cp -a web/out/. server/webui/dist/
CGO_ENABLED=0 go build -trimpath -tags embedui \
  -ldflags='-s -w -X main.version=0.3.27-opt.6-task-commander' \
  -o artex ./cmd/artex
cp config.example.json config.json
# 在本地 config.json 配置数据库；模型和权限在自己的部署中配置。
./start.sh
```

经验和链路复盘辅助程序在 `extensions/`，需要另外部署、配置工具和 Agent，见[安装说明](docs/setup.md)。

## 许可证

沿用上游 [GNU Affero General Public License v3](LICENSE)。前端和其依赖的许可证随原文件保留。
