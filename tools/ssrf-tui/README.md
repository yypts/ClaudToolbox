# ssrf-tui

基于 Qt 6 / PySide6 的离线 SSRF URL 变形桌面工作台：把 URL 当作纯字符串，输入基础 URL 或参数值，选择/组合绕过技术，实时查看变体、变换链、中间轨迹、过滤器假设与推荐理由。工具不发送 HTTP/DNS 请求、不扫描端口。

> 仅限授权测试。项目只生成字符串与知识提示。

## 安装与启动

```bash
cd ssrf-tui
.venv/bin/ssrf-tui
# 或
.venv/bin/python -m ssrf_tui
```

参数：`--custom PATH` 指定自定义 `transforms.yaml`（默认 `~/.ssrf-tui/transforms.yaml`）、`--check` 打印注册表统计、`--version`。

## 界面与功能

- 三栏界面：左侧技术/模板/策略（可折叠分类、搜索、参数包装模式），中间输入与实时预览（基础 URL、参数名/值、技术链标签可移除重算），右侧过滤器假设、推荐列表与速查。
- 102 个内置 Transform（IP 表示、URL 解析差异、协议、编码、重定向、主机/DNS、云元数据、内网服务等）、27 个过滤器假设、16 个组合策略、44 个模板骨架。
- 参数包装生成 `?url=...`、编码、JSON、表单、数组/对象参数、Header 占位、Base64/十六进制等形态。
- 技术链保留每步中间结果；自定义 YAML 可在重启后出现在面板、推荐与速查中。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+Shift+C`/按钮复制当前变体。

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
ssrf-tui/
├── ssrf_tui/
│   ├── __main__.py          # CLI 入口
│   ├── gui.py               # Qt 6 / PySide6 主窗口
│   ├── controller.py        # UI 无关控制器
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── registry.py / pipeline.py / recommender.py / param_builder.py
│   ├── catalog.py / url_utils.py / custom_transforms.py / yaml_lite.py
│   ├── transforms/          # 内置 Transform 实现
│   └── mixins/              # 控制器 mixins
├── examples/transforms.yaml
└── tests/                   # 79 项测试（含离线导入安全边界）
```

## 测试

```bash
.venv/bin/python -m pytest
```
