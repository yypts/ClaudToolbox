# ssti-tui

基于 Qt 6 / PySide6 的离线、上下文感知 SSTI 表达式变形桌面工具：按模板引擎、注入上下文与过滤器假设，对表达式执行可组合变形，实时查看变体、技术链与推荐，并内置引擎/链/策略/模板预设。

> 仅限授权测试。工具只生成文本，不执行模板、不访问网络。

## 安装与启动

```bash
cd ssti-tui
.venv/bin/ssti-tui
# 或
.venv/bin/python -m ssti_tui --engine jinja2 --context raw
```

参数：`--engine/-e NAME`（默认 jinja2）、`--context/-c ID`（默认 raw）、`--project-dir DIR`、`--user-dir DIR`、`--list-engines`、`--list-presets`、`--version`。

## 界面与功能

- 引擎与上下文选择、表达式编辑器（语法高亮/占位符导航）、转换规则链编辑、实时变体预览与步骤轨迹。
- 引擎指纹/过滤假设勾选、推荐排序与冲突提示、链构造与策略/模板预设、技术速查。
- 预设支持项目目录与用户目录 YAML 覆盖（`~/.ssti-tui`）；非法条目产生加载警告。

## 通用 GUI 特性

- 使用 Qt 6（PySide6）构建的暗色主题桌面界面，所有原 Textual/TUI 代码与依赖已移除。
- Qt 6 原生高 DPI 自动同步系统显示缩放；可用 `QT_SCALE_FACTOR` 或 `GUI_SCALE` 覆盖。
- 窗口尺寸按缩放后的逻辑屏幕自动收敛，避免高分屏超出屏幕。
- 字体大小可自定义：`Ctrl+=` / `Ctrl++` 放大、`Ctrl+-` 缩小、`Ctrl+0` 重置。
- 环境变量：
  - `GUI_SCALE=1.25` 或 `GUI_SCALE=125%`：覆盖显示缩放；
  - `GUI_FONT_SCALE=1.2` 或 `GUI_FONT_SCALE=120%`：启动字体缩放。
- 需要图形显示环境（X11/Wayland）；本项目 `.venv` 已用 Python 3.12 重建并安装 PySide6 及运行依赖。


## 项目结构

```text
ssti-tui/
├── ssti_tui/
│   ├── cli.py / __main__.py
│   ├── app.py               # Qt 6 / PySide6 主窗口
│   ├── controller.py        # UI 无关控制器
│   ├── dialogs.py / gui_utils.py / scaling.py
│   ├── models.py / registry.py / pipeline.py / recommender.py / presets.py
│   ├── context_builder.py / editor.py / filters.py / syntax.py
│   ├── engines/ chains/     # 引擎与链配置
│   └── presets/             # 内置预设 YAML
├── examples/                # 覆盖示例 YAML
└── tests/                   # 48 项测试 + 173 子测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
