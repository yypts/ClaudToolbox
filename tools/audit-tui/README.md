# audit-tui

基于 Qt 6 / PySide6 的离线静态代码审计与调用图可视化桌面工具：打开本地项目，识别入口、污点源、危险 sink、净化函数与中间件，构建函数级调用图，并审查“入口 → 污点源 → 调用链 → sink”的候选路径、控制流、置信度与误报风险。

> 仅限授权审计。目标代码不会被解析执行，不发送网络请求。

## 安装与启动

```bash
cd audit-tui
.venv/bin/python -m audit_tui /path/to/project
# 或
.venv/bin/audit-tui /path/to/project
```

参数：`--mode auto|treesitter|fallback`、`--fallback`、`--config YAML`、`--version`。`.venv` 已安装 `treesitter` 附加依赖。

## 界面与功能

- **顶部**：项目路径、解析模式徽标、扫描统计、命令栏（`/open <目录>`、`/mode auto|treesitter|fallback`、`/refresh`、`/rules <文字>`、`/copy`、`/help`、`/quit`）与“复制摘要 / 帮助”按钮。
- **左栏**：项目文件树（文件/函数，带入口/sink/source 标记）、入口列表（kind/framework/confidence 过滤）、入口树、Sink 列表（category/severity 过滤）、路径列表。
- **中栏**：调用图（入口正向调用链 / sink 反向调用者）、路径图 + 控制流摘要、只读源码视图（行号 + 审计标记）。
- **右栏**：路径详情、未解析调用、快速统计（扫描/解析、Sink 分类、路径置信度、入口类型、调用图）、规则速查（搜索 + 详情）。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+R` 重新扫描、`Ctrl+F` 搜索、`Ctrl+C` 复制路径摘要、`F1` 帮助。
- 缓存与规则层叠：内置规则 < 项目 `.audit-tui/rules/` < 用户 `~/.audit-tui/rules/` < `config.yaml` 的 `rule_paths`。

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
audit-tui/
├── audit_tui/
│   ├── main.py              # CLI 入口
│   ├── controller.py        # 扫描/选择/渲染控制器
│   ├── gui.py               # Qt 6 / PySide6 主窗口
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── core/                # 配置、模型、扫描器、缓存、规则注册表、项目构建
│   ├── parser/              # 语言检测、tree-sitter 解析器、fallback 解析器
│   ├── analyzer/            # 符号/调用图/source/sink/sanitizer/entry 检测、路径构建
│   ├── render/              # 调用树、路径树、控制流渲染
│   └── rules/               # 规则 YAML
├── examples/                # 演示项目（Express/Flask/Laravel/Spring/Go）
└── tests/                   # 核心与控制器测试（31 项）
```

## 测试

```bash
.venv/bin/python -m pytest
```
