# taint-tui

基于 Qt 6 / PySide6 的二进制静态污点传播与可控性分析桌面工具（ELF/PE/Mach-O，基于 capstone 静态反汇编）：识别输入源，在寄存器与可解析栈槽上追踪污点传播，定位返回地址覆盖、间接调用/跳转、`system`/`execve` 参数、格式化字符串、`memcpy` 目标、`write` 输出等 sink，输出带偏移、置信度、分支摘要和限制的 `TaintPath`。

> 仅限授权分析。不执行目标二进制、不启动进程、不生成 exploit。

## 安装与启动

```bash
cd taint-tui
.venv/bin/taint-tui samples/read_ret
# 或
.venv/bin/python -m taint_tui samples/read_ret
```

常用参数：`--config PATH`、`--no-cache`、`--max-depth`、`--max-paths`、`--max-rounds`、`--rules-dir DIR`、`--angr`（需安装 angr 额外依赖）、`--angr-timeout`、`--headless`（输出摘要）、`--json PATH`（配合 headless）。

## 界面与功能

- **顶部栏**：文件/格式/架构/PIE/入口/保护属性、缓存状态、统计、模式与 angr 状态。
- **左栏**：输入源列表、函数列表（源/调用关系/置信度）、选项面板（传播限制、angr 增强开关与超时/步数/状态数、重新分析、中止 angr）。
- **中栏**：反汇编（搜索地址/助记符，SRC/SINK/PATH 注释）、CFG（可达块、边、call 与当前路径热点 ★）、传播路径列表与摘要。
- **右栏**：路径详情（源/sink/分支/限制/步骤/片段）、Sink 列表、日志。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+R` 重新分析、`F5` 聚焦反汇编搜索。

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
taint-tui/
├── taint_tui/
│   ├── main.py / __main__.py
│   ├── gui.py               # Qt 6 / PySide6 主窗口
│   ├── controller.py        # UI 无关控制器与文本渲染
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── core/                # binary_loader / disasm_engine / cfg / func_detect / runner / cache / config / rules / model
│   ├── taint/               # source/sink 检测、propagation、cross_func、symexec、angr_enhance
│   └── rules/               # sources/syscalls/abi/sinks/packer_hints YAML
├── samples/                 # 测试用 ELF 样例
└── tests/                   # 36 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
