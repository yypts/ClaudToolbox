# vol3-tui

基于 Qt 6（PySide6）的离线内存镜像分析桌面工作台：默认通过 Volatility 3 Python API 与插件直接分析内存镜像，也可在界面中切换到 Volatility 2 引擎（Linux x86_64 内置官方 Vol 2 standalone 运行时，也可外接自定义 Vol2 命令或源码模式）。

> 仅限授权取证与安全分析。镜像只读打开，插件在隔离子进程中运行。

## 安装与启动

```bash
cd vol3-tui
.venv/bin/python -m vol3_tui /path/to/memory.raw
# 或
.venv/bin/vol3-tui /path/to/memory.raw
```

常用参数：

- `--symbol-dirs DIR`（可重复或分号分隔，覆盖配置并记住）
- `--config PATH`
- `--download-symbols` / `--no-download-symbols`（仅本次运行允许/禁止 Vol3 符号联网下载，不写入配置）
- `--engine vol3|vol2`
- `--vol2-command PATH`、`--vol2-python PATH`、`--vol2-path PATH`、`--vol2-profile PROFILE`
- `--version`

## 界面与功能

- **左栏**：引擎切换（Volatility 3 / Volatility 2）、Vol2 Profile 输入与内置 Profile 选择器、全局选项表单；镜像信息（大小/格式/OS/符号状态/插件数/下载模式）；“快捷”与“全部”插件标签页（文本过滤 + 分类过滤）。
- **主工作区**：当前插件与运行（F5）/取消（F6）/导出（F2）/符号下载开关（F8）/符号目录（F9）；进度条与状态文本；结果表格（`ttk.Treeview`，表头点击排序、全字段过滤 Ctrl+F、分页上/下页 Alt+←/→、单元格复制 F4/Ctrl+C、行详情）；后台插件子进程事件流。
- **导出**：CSV / JSON（带元数据），可仅导出过滤结果；已有文件需二次确认覆盖；后台写入并显示进度，可取消，原子替换与临时文件清理。
- **预设**：按引擎和插件保存/加载/删除命名参数预设（`presets.json`）。
- **符号管理**：符号目录编辑与校验、离线默认模式、缺失符号可操作提示、Vol3 插件成功运行后确认 OS。
- **日志与帮助**：可切换日志面板；F1 帮助。
- **HexBytes** 与 Vol2 已知 Bytes 字段自动展开 `<列> (hex)` 与 `<列> (ASCII)` 两列，可分别复制/过滤/排序/导出。

## 通用 GUI 特性

- 使用 Qt 6（PySide6）构建的暗色主题桌面界面，所有原 Textual/TUI 代码与依赖已移除。
- 自动同步系统显示缩放（Qt 6 原生高 DPI / Wayland / Windows / macOS 缩放；可用 `QT_SCALE_FACTOR` 或 `GUI_SCALE` 覆盖）。
- 字体大小可自定义：`Ctrl+=` / `Ctrl++` 放大、`Ctrl+-` 缩小、`Ctrl+0` 重置。
- 环境变量：
  - `GUI_SCALE=1.25` 或 `GUI_SCALE=125%`：覆盖显示缩放；
  - `GUI_FONT_SCALE=1.2` 或 `GUI_FONT_SCALE=120%`：启动字体缩放。
- 需要图形显示环境（X11/Wayland）；本项目 `.venv` 已用 Python 3.12 重建并安装 PySide6 及运行依赖。


## 项目结构

```text
vol3-tui/
├── src/vol3_tui/
│   ├── cli.py / __main__.py / app.py   # CLI 与兼容入口
│   ├── controller.py        # UI 无关控制器与 ResultsModel
│   ├── gui.py               # Qt 6 主窗口与弹窗
│   ├── config.py / plugin_catalog.py / presets.py / symbol_manager.py
│   ├── exporters.py / volatility_service.py / vol2_service.py
│   ├── worker.py / workers.py          # 隔离插件子进程协议与任务
│   └── vendor/volatility2/  # 内置 Volatility 2 运行时（GPLv2，未修改）
└── tests/                   # 96 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
