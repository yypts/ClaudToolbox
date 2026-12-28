# 项目级预设目录

`postexp-tui` 启动时按以下顺序加载预设：

1. 内置 Python 插件（`postexp_tui/services/`、`vectors/`、`echoes/`、`poststage/` 等）
2. 包内预设层 `postexp_tui/presets/*.yaml`（默认是空占位文件）
3. 项目预设层：当前工作目录的 `presets/`（或 `--project-dir` 指向项目的 `presets/`）
4. 用户预设层：`~/.postexp-tui/`（或 `--user-dir` 指定）

同一层内按 `services.yaml → vectors.yaml → echoes.yaml → poststage.yaml → templates.yaml → strategies.yaml` 的顺序处理，`assumptions.yaml` 为可选扩展。后加载的条目若 `id` 相同则覆盖先前的对象，新 `id` 追加并重新建立索引，重启后生效。

可直接复制的示例见仓库根目录的 `examples/vectors.yaml` 与 `examples/templates.yaml`。完整字段说明与安全边界见根目录的 `README.md`。
