# deser-tui

基于 Qt 6 / PySide6 的反序列化载荷可视化构造桌面工具：用“块 → 属性 → 值”的对象图手工搭建 PHP / Java / Python pickle / Ruby Marshal / .NET / YAML 序列化载荷，加载预置模板，导入已有载荷反向解析、修改并重新生成，同时查看魔术方法触发点与过滤器绕过知识。

> 仅限授权测试、教学与实验室研究。工具不执行任何反序列化、不启动子进程、不发送网络请求，也不内置 ysoserial/phpggc 完整链或二进制。

## 安装与启动

```bash
cd deser-tui
.venv/bin/python -m deser_tui
# 或使用便携启动脚本（需要带 Tk 的 Python 3.11+）
./run-deser-tui
```

参数：`--version`、`--check`（校验模板与知识库后退出）。

## 界面与功能

- **左栏模板库**：按格式分页展示内置 + 用户模板（`~/.deser-tui/templates/*.yaml` 可覆盖/追加），点击加载对象图。
- **对象图栏**：根块选择（◆ 标记）、块列表与属性（`名称 : 类型 = 摘要`）、添加块、添加属性、复制块、删除块。
- **属性编辑器**：块 ID/类名及格式专属字段（Java `serialVersionUID`/父类、PHP Serializable、pickle reduce/opcode 模式与协议、.NET Base64 载荷与替换映射、YAML 模块/标签类型/参数）；属性名、9 种值类型（string/int/float/bool/null/bytes/array/map/object_ref）、PHP 可见性/属主/引用类型、Java 类型代码与签名；JSON/字节转义校验。
- **输出栏**：生成状态与错误/警告、文本/反汇编、Hex、Base64 三视图，复制/复制 B64/导出/重算，魔术方法提示与当前格式过滤器绕过知识。
- **导入/导出**：PHP 直接粘贴序列化文本，Java/pickle/Ruby/.NET 粘贴 Base64；导出需在对话框中确认路径。
- 快捷键：`Ctrl+Q` 退出、`Ctrl+G` 重新生成、`Ctrl+I` 导入、`Ctrl+H` 帮助。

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
deser-tui/
├── deser_tui/
│   ├── main.py              # CLI 入口（--version/--check）
│   ├── controller.py        # 对象图编辑/生成/导入导出控制器
│   ├── gui.py               # Qt 6 / PySide6 主窗口与弹窗
│   ├── scaling.py           # 系统缩放与字体缩放同步
│   ├── core/                # graph / validator / serializer / templates / knowledge / encoding
│   ├── formats/             # PHP / Java / pickle / Ruby / .NET / YAML 构建与解析
│   ├── templates/           # 内置链模板 YAML
│   ├── magic/               # 魔术方法触发点 YAML
│   └── filters/             # 过滤器绕过知识 YAML
├── lib/                     # 便携运行时依赖（不含 Textual）
├── run-deser-tui
└── tests/                   # 6 项控制器测试
```

## 测试

```bash
.venv/bin/python -m pytest
```
