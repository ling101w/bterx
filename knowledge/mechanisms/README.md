# Mechanism & Differential Review Cards (`knowledge/mechanisms/`)

本目录存放**结构化的“原理 + 差分核查”参考卡片**，由 `kb_query`（支持 `tech` / `signal` / `category` 前置过滤与加权检索）和 Worker 启动期确定性匹配（`MatchMechanismCards`）共同索引。

## 为什么采用机理卡片

1. **避免低质扁平字典污染上下文**：大体积字典文件由独立的 `wordlists/` 目录承载，只供命令行工具使用，不进入知识检索。
2. **避免脆性个案脚本失灵**：单次具体环境的命令片断换一个中间件版本、网关或过滤策略就会失效；强代码基座真正需要的是“组件间解析差异的原理 + 可正交推导的检查维度 + 排误判据”。
3. **零模型开销的精准触达**：Worker 启动时按当前资产指纹和意图文本确定性推送最多 3 条高相关卡片的摘要与路径指针，需要时再通过 `read(path, offset, limit)` 按需精读全文。

## 标准卡片格式

每张卡片为一个 Markdown 文件，顶部必须包含 YAML Frontmatter：

```yaml
---
id: unique-kebab-case-id
title: 简明中文或英文标题
category: parser-differential   # 如 parser-differential / auth-boundary / config-review
summary: 一句话概括适用前提、核心解析/边界机理与核查目标（<=160字，会被直接推送给 Worker）
priority: 2                     # 可选，排序微调权重（0-5）
skills: [api-recon]             # 可选，关联的可执行 Skill 名称
triggers:
  techs: [nginx, spring, tomcat]
  signals: [403, path_prefix, reverse_proxy]
---
```

正文建议统一采用 5 段结构：

1. **前置指纹与触发特征**：什么架构组合、响应头、状态码或业务形态值得套用本卡。
2. **底层解析 / 边界原理**：各层组件（边缘网关、反代、框架路由、鉴权过滤器、后端解析器）在规范化、解码、优先级或信任边界上的具体分歧。
3. **最小区分探针**：先用 2~3 组低噪对照基线验证两层之间是否确实存在解析差，避免盲目枚举。
4. **常见拦截点与等价变形维度**：按正交维度列出可能产生等价语义差异的检查方向（如编码层级、路径规范化、参数位置/类型切换、头字段一致性等），供模型结合目标现场推演。
5. **真伪确认与排误判据**：如何排除 SPA 统一 200 回退页、网关默认错误页或软报错 JSON，以及需要留存哪些差分证据。
