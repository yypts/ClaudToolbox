# upload-tui

基于 Qt 6 / PySide6 的离线上传载荷骨架变形与解析差异速查桌面工作台，内置 webshell 与 `.htaccess` 文本骨架生成器。工具只生成文本骨架，不发送请求、不上传文件、不执行生成内容；仅显式导出对话框会在用户确认后写入 UTF-8 文本文件。

> 仅限授权测试。不保证任何绕过成功。

## 安装与启动

```bash
cd upload-tui
.venv/bin/upload-tui
# 或
.venv/bin/python main.py
```

参数：`--parser php|apache|nginx|iis|php_fpm|generic`、`--language php|jsp|asp|aspx|perl|python`、`--context multipart|base64|json|raw`、`--project-dir`、`--user-dir`、`--no-layers`、`--check`（47 项无界面自检）、`--list-transforms`、`--version`。

## 界面与功能

- **左栏**：目标解析器/语言/上下文选择；五个标签页：绕过技术（折叠类别 + 勾选技术链）、模板（懒加载 + 搜索/类别过滤，点击插入并选中首个占位符）、策略（一键应用）、解析差异、生成器（马骨架 / .htaccess 子面板，可应用为内容模板或互斥实时联动）。
- **中栏**：文件名 / Content-Type / 魔术字节输入、载荷内容编辑器（Tab/Shift+Tab 占位符跳转、补全候选）、已应用技术链（× 移除重算）、只读变体预览；全局搜索（Ctrl+F）。
- **右栏**：过滤器假设勾选、推荐技术（一键应用、冲突警告）、速查（解析差异 / 技术速查表）。
- **导出**：显式导出对话框，支持 preview/content/payload/request/config/webshell/htaccess 格式，默认拒绝覆盖已有文件。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+F` 搜索、`Ctrl+Shift+C` 复制预览。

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
upload-tui/
├── main.py                  # 顶层启动入口
├── upload_tui/
│   ├── __init__.py / __main__.py / main.py
│   ├── core/                # controller / model / registry / pipeline / recommender / request_builder / config_loader / export / selfcheck / cli
│   ├── gui/                 # app / left_panel / right_panel / dialogs / generators / widgets / option_map
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── transforms/ parsers/ webshell/ htaccess/
│   ├── presets/ templates/
└── tests/                   # 43 项测试（含安全边界与导出校验）
```

## 测试

```bash
.venv/bin/python -m pytest
```
