# postexp-tui

基于 Qt 6 / PySide6 的离线后渗透命令/API 骨架构造器与中间件知识速查桌面工具：选择服务、阶段、回显方式与过滤器假设，手工构造命令/API 骨架，实时查看已应用技术链、只读预览，并对照版本依赖、前置条件、沙箱与限制提示。

> 仅限已获明确授权的安全测试、CTF、教学与实验环境。工具不连接目标、不发送请求、不执行命令，只生成字符串骨架。

## 安装与启动

```bash
cd postexp-tui
.venv/bin/postexp-tui
# 或
.venv/bin/python -m postexp_tui
```

示例：`postexp-tui --service redis --stage probe --echo direct`。无界面参数：`--list-services`、`--list-vectors SERVICE`、`--list-templates`、`--list-strategies`。

## 界面与功能

- **顶部工具栏**：服务/阶段/回显选择、快捷命令输入（`/service`、`/stage`、`/echo`、`/apply`、`/help`）、复制预览（Ctrl+C）、帮助（F1）。
- **左栏**：服务/阶段面板、向量面板、其他服务面板、后阶段与回显面板、模板与策略面板；搜索框。
- **中栏**：基础输入编辑（占位符 `{NAME}` 导航/补全）、内联警告与一键替换、已应用技术链（点击移除并重算后续）、只读骨架预览。
- **右栏**：过滤器假设勾选列表、推荐骨架（高亮/冲突原因、一键应用）、速查（服务差异 / 版本依赖）、编码/格式辅助（URL/Base64/JSON 等）。
- 预设扩展 YAML：`~/.postexp-tui/`（或 `--user-dir`）与项目 `presets/`（或 `--project-dir`），非法条目只产生加载警告。
- 默认深色三栏布局；`Ctrl+Q` 退出。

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
postexp-tui/
├── postexp_tui/
│   ├── app.py               # Qt 6 / PySide6 主窗口与弹窗
│   ├── controller.py        # UI 无关 WorkbenchController
│   ├── gui_helpers.py       # GUI 辅助函数
│   ├── cli.py / constants.py / config_loader.py / builtins.py
│   ├── models.py / assumptions.py / registry.py / pipeline.py / recommender.py
│   ├── protocol_builder.py / encoders.py / yaml_lite.py
│   ├── templates.py / strategies.py
│   ├── services/ vectors/ echoes/ poststage/  # 数据插件
│   └── presets/             # 包内 YAML 叠加层
├── examples/                # 可复制 YAML 覆盖示例
└── tests/                   # 28 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
