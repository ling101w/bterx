# 常见假阳性与核验避坑清单（Verification Pitfalls）

> 适用范围：Web / API / 微服务 / GraphQL / SPA 通用探测与核验阶段。本清单仅为核验参考，始终以当前目标的实测响应为准。

## 1. SPA 前端路由 200 假阳性核验
- **适用场景**：Vue / React / Angular / Next.js / Nuxt / Webpack / Vite 等单页应用存在统一回退页。
- **核验要点**：单页应用对不存在的路径常返回 HTTP `200` + 相同 `index.html` 壳。判断接口或目录存在前，务必对比响应 `Content-Type`、长度与基线随机路径响应，避免把统一回退页误记为已确认接口或鉴权绕过。
- **失效条件**：目标端点返回真实结构化 API JSON 或独立状态码，而非 `index.html` 壳时。

## 2. HTTP 200 正文软拒绝 / 鉴权失败核验
- **适用场景**：Spring / Nginx / OpenResty / API Gateway 在未授权或错误时仍返回 HTTP `200`。
- **核验要点**：很多业务网关在未授权或报错时仍返回 HTTP `200`，并在 JSON 正文中写 `code!=0`、`login` / `unauthorized` / `expired` 或跳转页。写 `observed` 事实前必须核对正文里的实际业务数据与状态字段，不可仅凭 HTTP `200` 下结论。
- **失效条件**：网关严格使用 `401`/`403` 且返回正文包含真实受保护业务数据时。

## 3. WAF 拦截与限流特征识别
- **适用场景**：Cloudflare / Akamai / Aliyun WAF / ModSecurity / SafeLine / CDN 响应连续 `403`/`429`、验证码挑战或统一拦截页。
- **核验要点**：遇到连续 `403`/`429`/验证码或统一拦截页时，先确认是全路径限流还是特定参数触发，及时把触发条件与特征写入本任务资产备注（`record_fact asset_note=true`），避免重复高频请求浪费步数。
- **失效条件**：请求速率和载荷调整后已由源站应用正常返回业务响应。

## 4. Java / Spring 管理端点误报与前缀核验
- **适用场景**：Spring Boot / Tomcat / Jetty / Undertow 探测 Actuator / Swagger / Druid / Heapdump / Env / Mappings。
- **核验要点**：探测 Spring/Java 管理端点时需同时检查上下文前缀与 Whitelabel Error Page 特征，不要把自定义错误页当成有效端点；确认暴露时在 `evidence` 中保留完整路径与关键响应字段。
- **失效条件**：响应为真实 Actuator JSON 指标/配置正文而非统一错误页。

## 5. GraphQL 响应 `errors` 字段核验
- **适用场景**：GraphQL / Apollo 查询或变更端点。
- **核验要点**：GraphQL 请求即便认证失败或查询被拒通常仍返回 HTTP `200` 且 `data` 为 `null`、`errors` 非空。判断查询有效或存在越权时，必须核实 `data` 中返回了真实目标字段。
- **失效条件**：响应 `data` 字段返回真实目标记录且无鉴权拒绝错误。
