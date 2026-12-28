# CHG-030：移除前端离线 Mock 演示层与 25 个零引用闲置文件

- **日期**：2026-12-28
- **分支**：`feat/v2.8-muteki-src-absorption`
- **用户原始需求**：清理代码体检中识别出的「前端最大冗余源（`web/src/lib/mock/` 与未引用闲置前端文件）」。

---

## 一、修改内容

| 范围 | 修改说明 |
|---|---|
| `web/src/lib/mock/`（整目录删除，4 文件 / 7,145 行） | 移除仅供 Vercel 无后端演示（`NEXT_PUBLIC_MOCK=1`）使用的 `data.ts`、`handler.ts`、`enabled.ts` 与 `finding-time-sort.test.cjs`。 |
| `web/next.config.mjs`、`web/src/proxy.ts`、`web/src/lib/auth.ts`、`web/src/lib/api.ts`、`web/src/app/(auth)/{login,setup}/page.tsx`、`web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx`、`web/src/app/(main)/system/logs/page.tsx`、`web/src/lib/api-{proxy-pool,version}.test.cjs` | 清理 10 个文件中的 `NEXT_PUBLIC_MOCK`、`MOCK`、`mockHandle`、`mockReport`、`MOCK_LOGS` 分支与单测桩代码；严格保留真实后端通信、认证守卫 `proxy.ts` 与全部 6 组前端单元测试。 |
| 8 个零引用业务/布局文件（786 行） | 基于 Next.js 全入口依赖闭包核验后删除：`web/src/components/calendar/event-calendar-views.tsx`、`web/src/app/(main)/_components/sidebar/{nav-documents,nav-secondary,sidebar-support-card}.tsx`、`web/src/components/{date-range-picker,simple-icon}.tsx`、`web/src/proxy.disabled.ts`、`web/src/hooks/use-lg.ts`。保留 `web/src/scripts/generate-theme-presets.ts`（`package.json` 脚本入口）。 |
| 17 个零引用 `web/src/components/ui/*` 原语（2,061 行） | 删除未被引用的 shadcn/模板 UI 原语：`accordion`、`aspect-ratio`、`attachment`、`breadcrumb`、`bubble`、`button-group`、`carousel`、`context-menu`、`direction`、`input-otp`、`kbd`、`marker`、`menubar`、`message-scroller`、`message`、`navigation-menu`、`slider`。 |

---

## 二、规模变化、不变量核对与验证结果

- **规模变化**：`web/src` TS/TSX 源码由 `221` 文件 / `70,915` 行降至 `194` 文件 / `61,268` 行（含测试与配置共删 29 文件、净减约 10,120 行）。
- **不变量**：无后端逻辑、数据库 Schema、工具契约或 API 变更，严格满足 `INV-001` ~ `INV-014`（含 `INV-012` 静态导出与 `-tags embedui` 编译验证）。
- **验证状态**：`已通过测试`
  - `cd web && npx tsc --noEmit`：0 错误；
  - `cd web && node --test src/lib/*.test.cjs src/lib/*.test.mjs src/components/repeater/*.test.mjs`：**59/59** 全通过；
  - `cd web && npm run build:static`：**34/34** 静态页面全部构建成功并同步至 `server/webui/dist`；
  - `go build -tags embedui ./cmd/artex` 与 `go test -tags embedui ./server -run 'TestWebUI|TestEmbed'`：编译通过，`server/webui/dist/index.html` 已同步生成（未在本机另起 PG 实机冒烟 `/`）。
- **回退方式**：`git revert <commit>` 或切回标签 `design-v2.8.20`。
