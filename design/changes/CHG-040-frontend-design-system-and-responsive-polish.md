# CHG-040：保留原版「执徐 · ZHIXU」视觉，仅收口 6 处轻量中文化与功能小修复

- **日期**：2026-12-29
- **分支**：`main`
- **背景与负责人拍板**：
  - 初版提交 `d6b589f` 按通用设计清单统一改了圆角、边框、配色、侧边栏行高与总览 5 卡排布，经负责人真机预览 `http://127.0.0.1:13000/dashboard` 后明确拍板：「改了变丑了，保留原版视觉一动不动，只单独保留纯文字/功能小毛病修复」。
  - 本收口提交将全部视觉样式、配色、卡片、圆角、侧边栏与布局完整还原至 `546b26f` 原版，仅在原版基础上保留以下 6 处零视觉破坏的轻量修复。

---

## 一、最终保留的 6 处轻量修改（相对 `546b26f` 净差异）

| 文件 | 修改内容 | 视觉影响 |
|---|---|---|
| `web/src/app/(main)/_components/sidebar/search-dialog.tsx` | 顶栏 `Search` 按钮改为 `搜索`，弹窗占位符与空态中文化（`搜索页面、功能或系统配置…` / `未找到匹配项`），保留原版按钮样式不变 | 仅文案中文化 |
| `web/src/app/(main)/dashboard/page.tsx` | `LLM Token 消耗` 副标题 `activity` / `llm_usage` 改为 `活动统计` / `计量账本`；任务表格外包一层 `overflow-x-auto` 防横向撑出 | 仅文案中文化 + 防溢出 |
| `web/src/app/(main)/function/findings/page.tsx` | 筛选工具栏由 `flex-nowrap overflow-x-auto` 改为 `flex-wrap`，消除桌面端右侧「整理所选 / 导出」按钮被裁切问题 | 仅折行防裁切，原版 6 卡与风格不变 |
| `web/src/app/(main)/function/findings/_components/findings-table.tsx` | 桌面端「所属任务」列宽由 `w-32` 微调至 `w-44`，减少任务名过早省略 | 仅列宽微调 |
| `web/src/app/(main)/system/settings/page.tsx` | 内层嵌套的 `<main>` 改为 `<section aria-label="系统配置明细">`，消除双 `<main>` 地标问题 | 零视觉变化 |
| `web/src/components/markdown.tsx` | 行内 `<code>` 由 `break-all` 改为 `break-words`，避免短标识符被从中劈断 | 仅断词优化 |

---

## 二、验证状态与回退方案

- **验证状态**：`已通过测试`（`cd web && npx tsc --noEmit` 0 错误；6 组前端单测 59/59 全通过；桌面 `1440×900` 浏览器实拍复核原版视觉与 6 处小修生效；`cd web && npm run build:static` 生成 34/34 静态页并同步至 `server/webui/dist/index.html`；`go build -tags embedui ./cmd/artex` 编译通过；`server/webui/dist` 为 `.gitignore` 构建产物未入库，单二进制运行态 HTTP `/` 冒烟 `尚未验证`）。
- **不变量**：零后端 Go、Schema 或 API 变更，严格满足 `INV-001` ~ `INV-014`。
- **回退方式**：`git revert <commit>` 或 `git checkout 546b26f -- web/` 即可回到修改前状态。
