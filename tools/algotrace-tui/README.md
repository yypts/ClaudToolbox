# algotrace-tui

基于 Qt 6 / PySide6 的离线二进制逆向辅助桌面工具：在授权分析/CTF 场景中，对二进制中的“输入 → 变换 → 比较”路径做静态追踪，展示变换链、算法指纹与魔改变体、反汇编高亮、常量表视图，并生成 Python 正变换 / 逆运算 / 简单情形解法骨架。

> 仅限授权分析。工具只读取/反汇编目标文件，不执行目标，不自动求解 flag，不发送网络请求。

## 安装与启动

```bash
cd algotrace-tui
.venv/bin/python main.py examples/bin/xtea_O0
# 或
.venv/bin/python -m algotrace_tui examples/bin/xtea_O0
```

不带路径则打开空白工作台，可在顶部输入二进制路径后点击“分析”。

常用参数：`--check`（无界面自检）、`--json`（只输出分析 JSON）、`--force`（忽略缓存）、`--no-cache`、`--home DIR`、`--config PATH`。

## 界面与功能

- **顶部栏**：目标路径输入、分析/重算（F5）、当前算法标签、文件元信息与统计。
- **左栏**：输入点、比较点、常量表、算法指纹列表，点击联动右侧/中间视图。
- **中栏**：变换链（链/输入/步骤/比较节点，可点击）、反汇编（变换区间/循环边界/常量加载/焦点高亮）、常量表视图（十六进制 + ASCII、与标准表差异对比）。
- **右栏**：正变换骨架、逆运算骨架、简单情形解法骨架（只读文本 + 复制代码）、日志/限制说明。
- 结果内容寻址缓存；规则与代码模板可由 `~/.algotrace-tui/` 覆盖。
- 快捷键：`Ctrl+Q` 退出、`F5` 重新分析、`Ctrl+L` 聚焦路径输入。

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
algotrace-tui/
├── main.py                  # 顶层启动入口
├── algotrace_tui/
│   ├── main.py              # CLI（--check/--json/--force/--home/--config）
│   ├── controller.py        # UI 无关控制器与文本渲染
│   ├── gui.py               # Qt 6 / PySide6 主窗口
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── core/                # 模型、加载器、反汇编、CFG、数据流、分析、缓存、规则
│   ├── trace/               # 输入/比较/循环/常量表/变换链检测
│   ├── algos/               # 算法指纹（XOR/ARX/Feistel/S-Box/编码器/AES 等）
│   ├── codegen/             # 正变换/逆运算/解法骨架生成与模板
│   ├── rules/               # 规则 YAML
│   └── samples/             # 自检样例
├── examples/                # 演示源码与测试二进制
└── tests/                   # 核心与无显示控制器测试（27 项）
```

## 测试

```bash
.venv/bin/python -m pytest
```
