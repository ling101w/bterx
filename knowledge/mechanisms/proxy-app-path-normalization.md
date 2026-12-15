---
id: proxy-app-path-normalization
title: 边缘网关/反代与后端应用路由规范化差异核查
category: parser-differential
source: curated:architecture-differential-review
scope: generic
applicable_when: 存在边缘反代/API网关且特定路径前缀由前置层返回 403/401，而同服务其他路径由后端正常响应
invalidation_conditions: 源站直连无前置代理、或所有路径由同一应用层过滤器在严格规范化后统一鉴权
summary: 当边缘代理/网关与应用框架共同参与路径访问控制时，先比对两层在路径解码、分段归一化和前缀匹配上的解析差异，再确认访问边界是否一致。
priority: 2
skills: [api-recon]
triggers:
  techs: [nginx, openresty, envoy, kong, apache, cloudflare, spring, tomcat, jetty, express, fastapi]
  signals: [403, 401, path_prefix, reverse_proxy, gateway, route, acl, auth_filter]
---

# 边缘网关/反代与后端应用路由规范化差异核查

## 1. 前置指纹与触发特征
- 响应头或架构特征显示存在多跳转发（如 `Server: nginx` / `openresty` / `envoy` / `cloudflare` / API Gateway 位于 Spring、Tomcat、Node、Python 等后端之前）。
- 特定路径前缀（如管理接口、内部状态接口、静态/代理子路由）返回 `403` / `401` / 网关自定义拦截页，而同服务其他接口可正常由后端响应。

## 2. 底层解析与边界原理
边缘网关通常按**字面路径或自身解码一次后的路径**执行前缀/正则 ACL，而后端 Web 容器与框架路由器（如 Servlet 容器、Spring PathPattern/AntPathMatcher、Express/Flask Router）往往有独立的规范化规则：
- 解码次序差异：代理层是否解码百分号编码、后端是否再次解码。
- 路径分段归一化差异：多余斜杠、点段折叠、尾部斜杠与大小写敏感度。
- 容器特有语法差异：部分容器会剥离路径参数段（如分号后的参数属性），而前置代理把它视作普通路径字符。
- 代理重写配置差异：前缀拼接是否带尾部斜杠导致上下文边界漂移。

## 3. 最小区分探针
不要盲目跑大字典，先用 3 组对照基线判断两层响应归属：
1. **正常基线**：请求已知合法公开接口，记录后端特征头、响应格式和耗时。
2. **明确拒绝基线**：请求受限前缀，确认拦截响应来自边缘代理（如默认 Nginx 403 页）还是后端应用（如业务 JSON 报错）。
3. **无害规范化对照**：对已知公开路径做轻微等价写法变化（如大小写、尾部斜杠、编码等价字符），观察边缘层与后端各自是否接受并归一到同一路由。

## 4. 常见拦截点与等价变形维度
若第 3 步证实两层对同一路径的归一化行为不一致，可按正交维度做受控差分检查：
- **编码维度**：单次编码、双重编码、字符集与 UTF-8 归一化差异。
- **路径结构维度**：多余分隔符、点段折叠、尾部斜杠与大小写匹配规则。
- **容器语法维度**：不同后端运行时对路径参数分隔符或扩展名匹配的特殊处理。
- **路由头维度**：检查下游是否信任重写类头字段来覆盖原始路由判定。

## 5. 真伪确认与排误判据
- 必须排除 **SPA 前端统一 200 回退页**（对比随机不存在路径的 `Content-Type`、长度和正文结构）。
- 必须排除 **业务网关 HTTP 200 软拒绝**（正文 JSON 返回未登录/无权限错误码）。
- 确认差异成立时，在证据中同时保留：明确拒绝基线请求/响应、差分请求/响应，以及响应头/正文差异点（可用 `bterx-capture` 留证）。
