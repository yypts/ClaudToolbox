# bash-evasiv-tui

基于 Qt 6 / PySide6 的离线 Bash 命令混淆与 PHP 自增马生成桌面工具：手动构造 Bash 语法变体以辅助绕过防火墙/IDS/WAF 的字符或特征过滤，并可将完整 PHP 调用片段转换为无 ASCII 字母/数字的自增 payload。

> 仅限授权测试。工具只生成文本，不执行命令、不访问网络。

## 安装与启动

```bash
cd bash_evasiv_tui
.venv/bin/python -m bash_evasiv_tui
```

用户配置目录可用 `BASH_EVASIV_TUI_HOME` 覆盖（默认 `~/.bash-evasiv-tui`），YAML 自定义技术放在其中 `obfuscators.yaml`。

## 界面与功能

- **左栏**：Shell 选择（bash/sh/dash/zsh）；混淆技术分类 A–J（勾选即加入技术链，按注册顺序执行）、命令模板（点击插入并选中首个 `{占位符}`）、策略预设（一键写入技术链）。
- **中栏**：原始命令编辑器（实时/去抖重算，Tab/Shift+Tab 在 `{占位符}` 间跳转）、已应用技术链标签（点击移除并重算后续）、最终预览与步骤轨迹。
- **右栏**：过滤器假设勾选（驱动推荐排序与冲突警告）、每条规则的片段/阶段作用域设置、长度上限；推荐卡片一键应用、技术速查（F2）。
- 语法检查与 YAML 扩展加载；推荐与冲突分析覆盖 Shell 兼容性与作用域。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+R` 立即重算、`F2` 技术速查、`Ctrl+Shift+C`/按钮复制预览、`Tab`/`Shift+Tab` 占位符跳转。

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
bash_evasiv_tui/
├── bash_evasiv_tui/
│   ├── app.py               # 兼容入口
│   ├── gui.py               # Qt 6 / PySide6 主窗口与速查弹窗
│   ├── controller.py        # UI 无关工作台控制器
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── constants.py / filters.py / scope.py
│   ├── strategies.py / templates.py / registry.py
│   ├── pipeline.py / recommender.py
│   └── obfuscators/         # A–J 类混淆技术实现与 YAML 扩展加载
├── examples/obfuscators.yaml
└── tests/                   # 120 项测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
