# sqli-tui

基于 Qt 6 / PySide6 的离线、上下文感知 SQL 注入手工构造桌面工具：按数据库方言、注入上下文、过滤器假设与转换链实时生成 Payload 变体，并提供函数/注入预设、元数据速查、WAF 自定义替换与占位符导航。

> 仅限授权测试。工具只生成文本，不发送请求、不扫描目标。

## 安装与启动

```bash
cd sqli-tui
.venv/bin/sqli-tui
# 或
.venv/bin/python -m sqli_tui
```

参数：`--dialect NAME`（默认 mysql）、`--project-dir DIR`、`--user-dir DIR`、`--check`（仅校验预设/方言后退出）、`--version`。

## 界面与功能

- 方言与上下文选择、Payload 编辑器（占位符跳转与补全）、转换规则链（启停/排序/移除/参数）、实时变体预览、技术链步骤说明。
- 过滤器假设驱动推荐排序与冲突提示；策略/预设一键应用；函数预设、注入预设与元数据预设面板；技术速查与元数据弹窗。
- WAF 自定义替换设置（本次会话）；用户预设目录可覆盖/扩展内置 YAML 预设；预设持久化存储。
- 复制预览/导出等操作均只处理本地文本。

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
sqli-tui/
├── sqli_tui/
│   ├── gui.py               # Qt 6 / PySide6 主窗口与各类弹窗
│   ├── gui_controller.py    # UI 无关控制器
│   ├── cli.py / __main__.py
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── app.py / constants.py / completion.py / editor.py / text_utils.py
│   ├── dialects/            # 方言配置
│   ├── function_presets.py / injection_presets.py / metadata_presets.py
│   ├── preset_store.py / placeholders.py / quick_reference.py / waf.py / waf_settings.py
│   └── presets/             # 内置预设 YAML
├── examples/                # 可覆盖 YAML 示例
└── tests/                   # 35 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
