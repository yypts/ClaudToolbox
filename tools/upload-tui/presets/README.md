# 项目级预设目录

`upload-tui` 启动时会读取此目录下的以下可选文件，再读取 `~/.upload-tui/` 中的同名文件：

- `transforms.yaml`
- `assumptions.yaml`
- `strategies.yaml`
- `templates.yaml`
- `webshell.yaml`

格式示例见仓库根目录 `examples/`。这里默认不包含任何技术内容，全部内置数据位于
`upload_tui/presets/` 与 `upload_tui/templates/`。
