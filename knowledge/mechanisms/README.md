# Mechanism & Differential Review Cards (`knowledge/mechanisms/`)

本目录存放**结构化的“原理 + 差分核查”参考卡片**，默认通过 `kb_query`（支持 `tech` / `signal` / `category` 前置过滤与加权检索）**按需检索**，不默认自动注入提示词。

## 核心治理原则（当前证据优先）

1. **查证提示而非事实或授权**：任何离线卡片、历史经验或资产备注都只是查证提示，**不是当前目标的事实、授权或验收标准**；当前实测响应与证据永远优先于旧经验，旧经验不接管调度。
2. **完整溯源与失效边界**：每张卡片必须声明 `source`（来源）、`scope`（作用域）、`applicable_when`（适用条件）和 `invalidation_conditions`（失效条件）。
3. **严格作用域与跨项目权限隔离**：默认仅 `scope: generic` 通用机理卡可被跨任务读取；标注 `scope: company` / `scope: project`（或 `company_id` / `project_id`）的卡片，除非调用方拥有显式匹配权限，否则一律拒绝返回，绝不按同名对象/域名跨项目串读。
4. **字典与原理分离**：大体积字典文件由独立的 `wordlists/` 目录承载，只供命令行工具使用，不进入知识检索。

## 标准卡片格式

每张卡片为一个 Markdown 文件，顶部必须包含 YAML Frontmatter：

```yaml
---
id: unique-kebab-case-id
title: 简明中文或英文标题
category: parser-differential   # 如 parser-differential / auth-boundary / config-review
source: standard:http-parser-review   # 必填：来源（规范/评审文档/脱敏编号）
scope: generic                  # generic | company | project（非 generic 必须显式授权）
applicable_when: 明确适用前提（组件组合、响应特征或架构形态）
invalidation_conditions: 明确失效/不适用条件（何时应放弃套用本卡）
summary: 一句话概括适用前提、核心解析/边界机理与核查目标（<=160字）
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
