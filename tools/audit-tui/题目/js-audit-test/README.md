# audit-tui JavaScript 测试项目

这是一个**故意不安全**的 JavaScript 项目，只用于离线静态审计工具
`audit-tui` 的测试，不要安装依赖、不要启动服务器、不要执行其中任何代码。

## 怎么用

```bash
# 从压缩包解压后，把目录路径打开到 audit-tui
cd js-audit-test
audit-tui .
# 或
audit-tui /path/to/js-audit-test

# 验证降级解析模式
audit-tui --fallback .
```

在 TUI 里也可以输入 `/open /path/to/js-audit-test`。

## 文件覆盖

| 文件 | 测试点 |
|---|---|
| `server.js` | Express 应用、middleware、cron 入口 |
| `routes/index.js` | Express 路由注册、跨文件 handler、跨文件调用图 |
| `controllers/user.js` | `req.params`/`req.body`/`req.query` source、净化函数路径、`innerHTML`、`document.write`、JS 模板字符串中的 `v-html` 属性 sink |
| `controllers/command.js` | `child_process.exec`、直接执行与经过分支/服务层的路径 |
| `controllers/file.js` | `fs.readFile`、路径遍历、`fs.unlink`、try/catch 低置信度路径 |
| `controllers/template.js` | `handlebars.compile` 模板注入 |
| `controllers/ssrf.js` | `fetch(url)` SSRF |
| `controllers/sql.js` | SQL 拼接注入、字面量 `eval("1 + 1")` 的 info 级 sink |
| `controllers/nested.js` | 嵌套函数（tree-sitter 可解析，fallback 会记录跳过并降级） |
| `controllers/deep.js` + `services/deep.js` | 5+ 层调用链，低置信度路径 |
| `services/users.js` + `services/profile.js` | 跨 3 个函数的 `JSON.parse` 反序列化路径 |
| `services/shell.js` | 服务层 `exec`，用于分支/跨文件路径 |
| `jobs/cleanup.js` | cron 定时入口读取环境变量并调用 `fs.rm` |
| `events/orders.js` | EventEmitter 事件入口、`event.target.value` source |
| `cli/import.js` | `process.argv` CLI 入口、`fs.readFile` |
| `lambda/orders.js` | serverless `handler` 入口 |
| `pages/api/health.js` | Next.js Pages API 默认导出入口 |
| `app/api/status/route.js` | Next.js App Router `GET` 路由入口 |
| `middleware/auth.js` | `req.headers` source 与 Express middleware 入口 |
| `components/Profile.js` | JSX `dangerouslySetInnerHTML` sink（组件导出） |

## 建议预期

- 至少识别到 Express 路由、Express middleware、cron 定时任务、EventEmitter
  事件、Node CLI、Next.js API 路由和 serverless handler 入口。
- 至少生成 `exec`、`eval`、SQL、XSS（`innerHTML`）、`JSON.parse`、
  `fetch`、`handlebars.compile`、`fs.readFile`、`fs.unlink`、`fs.rm` 等 sink。
- 同时存在 high/medium/low 路径、sanitizer 路径、分支路径和 try/catch 路径。
- 解析错误和未解析调用应根据实际环境显示；这是静态工具，不保证执行目标代码。

## 参考结果（audit-tui 1.0.0）

在这个测试项目上运行 `audit-tui` 1.0.0 得到：

| 解析模式 | 入口 | Sink | 路径 | 路径置信度 | 解析错误 |
|---|---:|---:|---:|---|---|
| tree-sitter | 49 | 24 | 38 | 12 high / 22 medium / 4 low | 0 |
| fallback | 24 | 24 | 20 | 11 high / 7 medium / 2 low | 1（嵌套函数跳过） |

这些数字会随工具版本、规则更新和入口判定策略变化；它们只是用来确认测试包是否覆盖了多种类型的入口、sink 和路径。

本项目中的代码和配置均为测试数据；**仅限授权审计**。
