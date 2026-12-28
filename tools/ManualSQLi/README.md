# ManualSQLi

ManualSQLi 是一个轻量级、交互式的手动 SQL 注入请求测试桌面工具，参考 Burp Repeater 的工作方式：保留请求模板，手动输入 Payload、选择转换规则与注入位置，逐步查看转换结果与最终 HTTP 请求，确认后才发送。不做字典、批量扫描、自动枚举或时间盲注探测。

> 仅限已获明确授权的目标。每次发送都会弹出确认对话框；每个主机在本次会话首次发送前还需确认授权。`--authorized` 仅跳过逐主机授权确认，不跳过发送确认。

## 安装与启动

```bash
cd ManualSQLi
.venv/bin/python main.py
# 等价
.venv/bin/python main.py repl
```

带初始模板启动：

```bash
.venv/bin/python main.py repl --url 'https://host/search?id=1' --authorized
.venv/bin/python main.py repl --raw-file request.txt --marker '{{INJECT}}' --scheme http
```

CLI 子命令（无界面）：`transforms list|new`、`history list|show|clear`、`config show|set`、`replay <history_id>`。

## 界面与功能

- **左栏（请求模板）**：结构化请求支持 HTTP 方法、URL、注入位置（url_param/form/json/multipart）、注入参数/JSON 路径、请求头、Cookie、表单/JSON/multipart 请求体；Raw HTTP 标签支持完整请求文本、注入标记与 scheme。所有输入在“应用模板/发送”时校验。
- **中栏（Payload 与转换规则）**：原始 Payload 编辑（去抖实时预览）、可排序/启停/删除/编辑参数 JSON 的转换规则链、添加/重载自定义规则、Payload 轨迹（每一步转换前/后）、最终 HTTP 请求预览（方法/URL/请求头/正文/编码说明）。
- **右栏（响应与历史）**：本次会话响应列表、状态码/耗时/响应头/格式化正文（JSON/HTML）、正文搜索、与上一条响应的 unified diff；SQLite 历史列表可点击加载模板与 Payload。
- **设置**：timeout、proxy、TLS 校验、重定向、响应大小/显示上限、历史敏感头保存开关。
- 发送流程：预览确认 → 首次主机授权确认（如需要）→ 后台线程发送 → 写入历史（默认脱敏 Cookie/Authorization 等敏感头）。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+Enter` 发送、`Ctrl+P` 生成预览。
- 数据目录默认 `~/.manualsqi/`（`MANUALSQLI_HOME` / `MANUALSQLI_CONFIG` 可覆盖）。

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
ManualSQLi/
├── main.py                  # Typer CLI 与 GUI 启动
├── gui_controller.py        # UI 无关控制器（模板/规则/发送/历史）
├── gui_app.py               # Qt 6 / PySide6 主窗口与确认/设置弹窗
├── scaling.py               # 系统缩放与字体缩放同步
├── core/                    # payload / transform / encoder / request / response / history
├── transforms/              # 内置与自定义转换规则
├── models/                  # RequestTemplate / ResponseData
├── config/settings.py       # Pydantic 设置读写
├── ui/                      # CLI Rich 展示
└── tests/                   # 112 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
