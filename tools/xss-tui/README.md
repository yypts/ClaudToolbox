# xss-tui

基于 Qt 6 / PySide6 的离线、上下文感知 XSS Payload 构造桌面工具：按注入上下文、浏览器/编码器、过滤器假设与技术链实时生成变体，并内置事件/过滤/CSP/mXSS/协议/sink 目录与推荐速查。

> 仅限授权测试。工具只生成字符串，不执行载荷、不访问网络。

## 安装与启动

```bash
cd xss-tui
.venv/bin/xss-tui
# 或
.venv/bin/python -m xss_tui --context html_text --browser chrome
```

参数：`--project-dir DIR`、`--user-dir DIR`、`--context ID`（默认 html_text）、`--browser ID`（默认 chrome）、`--list`、`--check`（校验预设引用/加载状态后退出）、`--version`。

## 界面与功能

- 上下文与浏览器选择、Payload 编辑器（语法提示/自动补全/占位符处理）、可组合转换与编码/绕过技术链、实时变体预览与中间轨迹。
- 过滤器假设与推荐排序/冲突警告；策略/模板预设；事件、过滤器、CSP、mXSS、协议、sink 目录速查与多视图参考；用户预设 YAML 覆盖与校验。
- 输出支持复制与导出文本；不执行任何生成内容。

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
xss-tui/
├── xss_tui/
│   ├── cli.py / __main__.py
│   ├── gui.py               # Qt 6 / PySide6 主窗口与弹窗
│   ├── gui_controller.py    # UI 无关控制器
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── app.py / autocomplete.py / context_builder.py / encoder.py / pipeline.py
│   ├── params.py / placeholders.py / recommender.py / registry.py / search.py / screens.py
│   ├── csp_catalog.py / events_catalog.py / filters_catalog.py / mxss_catalog.py
│   ├── protocols_catalog.py / sinks_catalog.py / strategies_catalog.py
│   └── presets/             # 内置预设 YAML
├── examples/                # 覆盖示例 YAML
└── tests/                   # 18 项测试（含安全边界）
```

## 测试

```bash
.venv/bin/python -m pytest
```
