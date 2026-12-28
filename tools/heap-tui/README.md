# heap-tui

基于 Qt 6 / PySide6 的 glibc 堆布局建模器、模拟地址空间与攻击可行性推演桌面工具：通过 malloc/free/edit 等操作推演 chunk 状态、bin 链与 31 条攻击路径的可行性，所有地址均为占位模型，不执行任何真实内存操作。

> 仅限授权测试与 CTF 学习。工具只做静态建模与推演。

## 安装与启动

```bash
cd heap-tui
.venv/bin/python main.py
# 或
.venv/bin/python -m heap_tui
```

## 界面与功能

- **左栏**：glibc 版本（2.23–2.39 等）、架构、safe-linking / tcache / top 可写开关、`target_info['TARGET']`、malloc/free/edit 输入、手动添加 chunk、快速布局模板（fastbin_dup、tcache_two_free、unsorted_bin_leak、off_by_null 等）与 bin 文本框。
- **第二栏**：按地址排序的 chunk 列表（selected 高亮、大小/bin/in_use/地址/fd/bk/notes），点击选择 chunk。
- **第三栏**：块编辑器（data 支持 hex/ASCII/int，填充/重复/目标长度，应用修改、清除 tcache key、复制/概览）、模拟地址面板（添加/模板/保存/删除，`{__ref__}` 等语义模板）。
- **右栏**：攻击可行性路径（feasible/partial/blocked/n/a 列表、详情、一键添加缺失模拟地址）、一致性检查、bin 视图、safe-linking 编码计算器。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+R` 重新分析、`F2` 打开 Bin 检查器（点击定位 chunk 并关闭）。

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
heap-tui/
├── main.py                  # 顶层启动入口
├── heap_tui/
│   ├── main.py / __main__.py
│   ├── controller.py        # UI 无关 HeapController
│   ├── gui/                 # Qt 6 / PySide6 主窗口、面板、Bin 检查器、控件
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── core/                # model / ops / version / consistency
│   ├── analyzer/            # 31 条攻击路径可行性分析
│   ├── presets/             # 布局模板 YAML
│   ├── hexedit.py / editor_helpers.py / formatting.py / sim_templates.py / safe_link.py
└── tests/                   # 49 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
