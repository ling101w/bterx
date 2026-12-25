# CHG-023: Go Module 路径正式去域名并更名为 `zhixu`

- **日期**：2026-12-25
- **分支**：`feat/v2.8-muteki-src-absorption`

## 1. 用户原始需求

> 将 Go 内部导入路径中的 `github.com/Autumn-27/artex/...` 去掉，直接把 `go.mod` 改为 `module zhixu` 并将内部 import 统一改为 `zhixu/...`（第三方 SDK `github.com/Autumn-27/norma` 保留不变）。

## 2. 改造内容

| 维度 | 改造前 | 改造后 |
|---|---|---|
| `go.mod` 模块声明 | `module github.com/Autumn-27/artex` | `module zhixu` |
| 内部包导入路径（235 个 `.go` 文件，390 处） | `"github.com/Autumn-27/artex/<pkg>"` | `"zhixu/<pkg>"` |
| 第三方依赖 | `github.com/Autumn-27/norma v0.4.3` 等外部模块 | 保持不变 |
| 设计文档 | `design/PRD.md` 记录旧模块路径 | 更新为 `module zhixu` |

## 3. 影响范围与不变量核查

- **纯编译期包路径重命名**：零运行时业务逻辑变更、零数据库 Schema 变更、零工具 Schema/提示词变更（无需递增迁移标志）、零前端产物变更；`INV-001` ~ `INV-014` 均未受影响。
- **回退方案**：单提交 `git revert <commit>` 即可无损恢复原 `github.com/Autumn-27/artex` 模块路径。

## 4. 验证记录

| 检查项 | 命令与真实结果 | 状态 |
|---|---|---|
| 残留扫描 | `grep -rn 'github.com/Autumn-27/artex' --include='*.go' go.mod .` → 0 处残留 | `已通过测试` |
| 依赖与静态检查 | `go mod tidy && go vet ./...` → 0 错误 0 告警 | `已通过测试` |
| 嵌入式与工具二进制编译（`INV-012`） | `go build -tags embedui ./cmd/artex` & `go build ./cmd/kb-sync` 均成功 | `已通过测试` |
| 竞态单元测试与全包编译 | 16/16 无需外部 PG 的包 `go test -race -count=1` 全绿（`zhixu/cmd/...`、`config`、`connectors`、`evidence`、`guard`、`intercept`、`intercept/jev`、`llmhttp`、`llmpool`、`llmrec`、`mcphttp`、`notify`、`sidequestion`、`traffic`、`vault`）；`agent`/`db`/`server` 测试二进制 `go test -c` 全通过 | `已通过测试` |
