# 内置预设目录

内置上下文、浏览器、变形技术、事件、协议、模板、策略、Sink、mXSS 与过滤器
直接由 `xss_tui` 的 Python 插件与目录模块提供。本目录预留给随包分发的
YAML/JSON 预设；启动时加载顺序为：

1. `xss_tui/presets/`（本目录，可选的随包 YAML）
2. `<项目目录>/presets/`
3. `~/.xss-tui/`

后加载的同 id 条目覆盖先加载的条目。支持的文件名：

`contexts.yaml`、`browsers.yaml`、`transforms.yaml`、`events.yaml`、
`protocols.yaml`、`templates.yaml`、`strategies.yaml`、`sinks.yaml`、
`mxss.yaml`、`filters.yaml`、`csp.yaml`。

YAML 子集说明、字段示例与 `transforms.yaml` 的最小样例见项目根目录
`README.md` 与 `examples/transforms.yaml`。
