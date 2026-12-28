# CHG-034：补齐 Jev 初筛 + LLM 二审双层审核前端配置与后端二审自动回退

- **日期**：2026-12-28
- **分支**：`main`（同步 `feat/v2.8-muteki-src-absorption`）
- **原始需求**：「`https://artex.nenuctf.pw/system/intercept/` 你帮我把 jev 和 LLM 的双层审核弄好」

---

## 一、问题诊断

1. **前端 UI 缺失 `secondary_profile_id` 入口**：`web/src/lib/types.ts` 与 `web/src/app/(main)/system/intercept/page.tsx` 的 `JudgeCard` 仅展示单一 `profile_id`（主审）与 `confidence_threshold`，完全无法在界面查看、切换或测试 LLM 二审模型，也缺少双层审核启用状态展示。
2. **后端二审单点脆弱（原 `STATE.md` 已登记隐患）**：`server/intercept.go` `maybeSecondaryLLMReview()` 仅尝试 `secondary_profile_id` 单个 Profile，一旦遭遇 `403`/`429`/超时或裁决格式不可解析就直接放弃并回退至 Jev 的 `ask` 结论，导致无人值守任务进入 5 分钟人工审批冻结（`18919` 日志实录 6 次 `[intercept-cascade]` 失败）。

---

## 二、修改内容

| 文件 | 修改说明 |
|---|---|
| `web/src/lib/types.ts`、`web/src/app/(main)/system/intercept/page.tsx` | ① `JudgeConfig` 新增 `secondary_profile_id: number`；② `JudgeCard` 启用 Jev 主审时显式呈现「一审模型（Jev 快速初筛）」+「Jev 低置信度阈值」+「二审模型（LLM 语义复核）」下拉选择（过滤 `format !== "jev"`，支持 `0` 关闭）+「测试一审连通」/「测试二审连通」双按钮，并在顶部高亮栏展示 `双层审核：Jev 初筛 → <模型名>` 状态徽标；③「拦截范围」弹窗新增 `SRC_NET_PROBE` 分组（「发包与协议探测（SRC）」：`http_send`、`race_probe`、`ws_probe`），不污染 Worker 常驻 `BuiltinToolSeeds`；④ 静态导出并同步至 `server/webui/dist`。 |
| `intercept/intercept.go`、`intercept/default_tools_test.go` | 将 `http_send`、`race_probe`、`ws_probe` 纳入 `defaultEnabledTools`（8 → 11 项），确保懒加载发包/竞态/WebSocket 探测工具经 `tool_disclosure.go` `OnBeforeCall` 进入统一静态规则 + Jev/LLM 双层审核链；新增单测 `TestDefaultEnabledToolsIncludesLazyNetworkProbes`。 |
| `server/intercept.go`、`server/intercept_cascade_test.go` | 新增 `secondaryJudgeCandidates(primaryID, secondaryID)`（首选 `secondary_profile_id` + 最多 2 个健康且非-`jev`、非-`pool_exclude`、未熔断的备用 Profile），`maybeSecondaryLLMReview()` 顺次尝试并在命中备用时在理由中标注 `[Jev初筛→LLM二审(<原因>·备用#<id>)]`；新增 PG 单测 `TestMaybeSecondaryLLMReviewFallsBackToHealthyBackupProfile` 覆盖 403 故障转移与 `pool_exclude` 跳过。 |

---

## 三、不变量核对与验证结果

- **不变量**：严格遵守 `INV-006`（全工具护栏一致）、`INV-007`（密钥隔离）、`INV-012`（Next.js `npm run build:static` 同步 `server/webui/dist` + `-tags embedui` 编译且 `/` 与 `/system/intercept/` HTTP `200`）。
- **验证状态**：
  - `cd web && npx tsc --noEmit && npm run build:static`：`已通过测试`（34/34 静态页生成并同步 `server/webui/dist`）
  - `go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...`：`已通过测试`
  - `go test -race -count=1 ./intercept`：`已通过测试`（含 `TestDefaultEnabledToolsIncludesLazyNetworkProbes`）
  - 临时 PG `ARTEX_PG_DSN=... go test -race -count=1 -v -run "TestJevCascade|TestJudgeConfig|TestSecondaryReview|TestMaybeSecondaryLLMReview|TestReviewCompletion" ./server`：`已通过测试`
  - `-tags embedui` 启动冒烟（`/`、`/system/intercept/` 均 HTTP `200`）+ 蓝旭 `18919` 热更实机校验：`已通过测试`
- **回退方式**：`git revert <commit>`，蓝旭回切 `artex.bak-pre-scope`（或 `artex.bak-pre-chg034`）。
