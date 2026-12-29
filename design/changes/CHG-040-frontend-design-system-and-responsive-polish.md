# CHG-040：前端 25 项设计规范统一与电脑/平板/手机三端视觉精修

- **日期**：2026-12-29
- **分支**：`main`
- **用户原始需求**：对照圆角与形状、间距与留白、对齐与布局、字体与信息层级、颜色与装饰、产品辨识度共 25 项设计规范全面审计前端，并在交付前使用真实浏览器分别检查电脑、平板与手机实际截图，发现问题即修改、重新截图复检直至全部达标。

---

## 一、核心改造内容

| 维度 | 改造前问题（实拍初检定位） | 改造后机制（三端复检全部 PASS） | 涉及文件 |
|---|---|---|---|
| **圆角、形状与边框系统** | `Badge` 默认 `rounded-4xl` 全胶囊；按钮混用非标圆角；`Card` 同时带 `ring-1` 与业务 `border` 造成双描边；`Input`/`Textarea` 聚焦出现双层粗环；`TabsList` 锁定单行 `h-8` 导致折行溢出遮挡 | 统一 `globals.css` 圆角阶梯（`4/6/8/12/16px`）并将浅色 `--muted-foreground` 提至 `#52525b` 增强可读性；`Badge` 统一改 `rounded-md` 消除胶囊滥用；`Button` 规整圆角与 `4/8/12/16px` 间距；`Card` 收口为单层轻柔 `border` + 轻阴影；`Input`/`Textarea` 统一柔和单层焦点框；`TabsList` 改 `min-h-8 h-auto` 完整包裹折行标签 | `web/src/app/globals.css`, `web/src/components/ui/{badge,button,card,input,textarea,tabs}.tsx` |
| **全站壳层与多屏断点** | 侧边栏断点停在 `768px`，致平板 `768×1024` 侧栏不收起、全站顶栏头像被右裁；顶栏残留英文 `Search ⌘J`；桌面 `1440×900` 侧栏底项「系统配置」被截半且侧栏头与右侧顶栏底边错位 12px；dev 模式左下角 `N` 浮标压住品牌与账号栏 | 将抽屉切换断点与 CSS 同步升至 `1024px`（`<1024px` 手机/平板均走抽屉）；`SearchDialog` 全中文化为 `搜索 ⌘J`；手机端隐藏低优版本号/时钟保头像完整；侧栏顶栏严格对齐 `h-12`（`y=48px`）并优化分组垂直节奏，桌面 `1440×900` 23 项完整收口；`next.config.mjs` 关闭 `devIndicators` | `web/src/hooks/use-mobile.ts`, `web/src/components/ui/sidebar.tsx`, `web/src/app/(main)/_components/{main-content,live-clock}.tsx`, `web/src/app/(main)/_components/sidebar/{app-sidebar,nav-main,nav-user,search-dialog}.tsx`, `web/next.config.mjs` |
| **总览页 `/dashboard`** | 5 张等大 KPI 卡在平板/手机落单空洞；图表与资产条使用违和蓝紫配色；暴露英文 `activity`；大量 `9px/10px` 蚂蚁字与白底浅灰低对比度；系统状态卡套卡；手机端「最近任务」空态右偏裁切 | 重构为主次分明的 `5+7` 态势总览带（零落单）；全图表回归玄墨/朱砂/青石绿品牌色并中文化为「活动汇总 / 计量账本」；辅助文字最低 `12px` 与高对比度双模色；系统状态改为单层 `divide-y` 清单；空态独立居中渲染，有数据时表格具备横滚保护 | `web/src/app/(main)/dashboard/page.tsx` |
| **对话页 `/chat`** | 平板 `768px` 强行左右分栏把右侧压塌至 140px、输入框挤成 40px 竖条；底部模型「默认」文字对比度偏低 | 升级左右分栏断点至 `lg:`（`<1024px` 上下分栏宽敞展示）；`Composer` 重构为上下结构（全宽输入区 + 下方 Agent/附件/发送条），三端永不挤压；提升底部模型条对比度与分隔清晰度 | `web/src/app/(main)/chat/page.tsx` |
| **工具与 Agent 目录** | `/system/tools` 手机 75 张卡向右溢出视口；两页均存在外层大卡套小卡、胶囊与矩形混用、平板标题与徽章换行错位及 `/system/agents` 9 卡平板 2 列落单 | 去除外层套壳大卡直接铺展单层悬浮白卡；卡片加 `w-full min-w-0 overflow-hidden` 零溢出；工具卡头部严格「左截断工具名 + 右等宽调用数」，元信息统一收到底部；Agent 页在平板切 `3×3` 零落单；抽屉窄屏自适应全宽 | `web/src/app/(main)/system/{tools,agents}/page.tsx` |
| **发现、资产、任务、拦截与设置页** | `/function/findings` 三端筛选栏裁切 + 6 等大卡空态滥用亮红橙图标；`/function/assets` 手机/平板 Tab 硬裁 + 空表截断与大留白；`/system/intercept` 手机范围条挤成单字 `B`、平板/手机规则表溢出、紫色装饰；`/system/settings` 目录裁切 + 嵌套双 `<main>` + 搜索框不齐 + 纯黑割裂选态；`/function/tasks` 按钮位置与空态指引矛盾、手机操作栏松散 | 发现页改双层折行筛选栏 + `5+7` 态势条（0 值克制中性）；资产页折行 TabList + 独立空态卡；拦截页手机/平板 `<1024px` 降级为 1 列/2 列规则卡片、长正则 `break-all`、清除紫色改朱砂；设置页消除双 `<main>`、搜索框对齐右缘、目录 768px 5 列/390px 2×2+满宽、柔和选态+朱砂图标；任务页操作组归位右上角，手机 2×2 满宽网格 | `web/src/app/(main)/function/{findings,assets,tasks}/page.tsx`, `web/src/app/(main)/system/{intercept,settings}/page.tsx` |
| **登录与初始化页** | `/setup` 副标题产生孤字 `位)`；移动/平板 Logo 居中与左对齐表单中轴分裂；平板单列表单外围留白过大；聚焦双环 | 移动端品牌标识改左对齐与表单成一条轴线；精炼文案配 `text-pretty` 去孤字；平板端（`sm:`~`lg:`）在石灰底上呈现精致居中悬浮白卡，桌面保持深玄墨分栏；焦点框统一单层柔和态 | `web/src/app/(auth)/{login,setup}/page.tsx` |

---

## 二、验证记录（`已通过测试`）

| 验证项 | 真实执行命令 / 实拍方式 | 结果 |
|---|---|---|
| TypeScript 类型检查 | `cd web && npx tsc --noEmit` | 0 错误 |
| 前端单元测试 | `cd web && node --test src/lib/*.test.cjs src/lib/*.test.mjs src/components/repeater/*.test.mjs` | **59/59** 全通过 |
| 真实浏览器三端巡检（3 轮迭代） | 隔离本地 PG + Go 后端 + Next.js 实例，真实浏览器在 **1440×900（电脑）、768×1024（平板）、390×844（手机）** 逐页实拍复核（首轮发现 19 项问题 → 次轮 7/10 PASS 定位 3 项残余 FAIL → 终轮 10/10 全部 PASS，控制台 0 报错、网络 0 异常） | **10/10 全三端 PASS** |
| 静态导出与嵌入式 Go 编译（`INV-012`） | `cd web && npm run build:static`（34/34 静态页）→ 同步至 `server/webui/dist` → `go build -tags embedui ./cmd/artex` | 全部成功 |

## 三、不变量与回退方案

- **不变量**：纯前端视觉与多屏适配升级，零 Go 后端业务逻辑、PG Schema、工具契约或认证协议变更；严格满足 `INV-001` ~ `INV-014`（`INV-012` 已同步静态构建并验证 `-tags embedui` 编译）。
- **回退方案**：`git revert <commit>` 后重新执行 `cd web && npm run build:static && rm -rf ../server/webui/dist && cp -R out ../server/webui/dist` 并以 `-tags embedui` 编译即可无损回退。
