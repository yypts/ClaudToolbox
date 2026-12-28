<div align="center">

<img src="icon/claud-toolbox.svg" width="128" alt="ClaudToolbox icon">

# ClaudToolbox

**统一离线安全测试工具箱 · Qt 6 / PySide6 桌面应用**

将 15 个安全测试工具整合到一个桌面启动器中：每个工具都在独立子进程里运行，
界面风格一致，支持系统 DPI 同步与字体缩放。仅用于**已获明确授权的安全测试、教学与实验环境**。

</div>

## 功能特性

- **统一启动器**：卡片式工具面板，按分类展示 15 个工具，支持关键字搜索、启动/停止与运行状态显示。
- **进程隔离**：每个工具以独立子进程启动，互不影响；关闭工具箱会自动结束仍在运行的工具。
- **文件类工具快捷入口**：`taint` 与 `vol3` 启动时自动弹出文件选择框（二进制 / 内存镜像），并附带正确参数启动。
- **统一界面体验**：所有工具均为 Qt 6 / PySide6 GUI，支持：
  - `Ctrl+=` / `Ctrl++` / `Ctrl+滚轮`：放大字体
  - `Ctrl+-` / `Ctrl+滚轮`：缩小字体
  - `Ctrl+0`：重置字体大小
  - `GUI_SCALE=1.25` / `GUI_FONT_SCALE=1.2`（或 `125%` / `120%`）环境变量覆盖显示缩放与启动字体比例
- **完整离线/可控**：除 `ManualSQLi` 在人工确认授权后手动发送请求外，其余工具不联网、不扫描、不执行目标。
- **一键打包**：提供 Flatpak manifest 与构建脚本，附带多尺寸应用图标与 `.desktop` / AppStream 元数据。

## 内置工具（15 个）

| 分类 | 工具 id | 名称 | 用途 |
| --- | --- | --- | --- |
| 信息侦察 | `recon` | recon | 授权 Web 信息侦察编排与证据聚合（被动/DNS/主动探测、指纹、目录发现、JS 分析与报告导出） |
| 二进制分析 | `algotrace` | algotrace | ELF / PE / Mach-O 二进制静态变换链追踪、算法指纹识别与 Python 骨架生成 |
| 二进制分析 | `taint` | taint | 二进制静态污点传播与可控性分析（启动时选择二进制文件） |
| 二进制分析 | `vol3` | vol3 | 离线内存镜像分析，Volatility 3 API + 内置 Volatility 2 standalone（启动时选择镜像） |
| 漏洞利用 | `heap` | heap | glibc 堆布局建模、chunk/tcache/fastbin 操作与利用可行性推演；chunk 编号为纯数字，编辑器支持 ASCII/HEX 模式 |
| Web 安全 | `sqli` | sqli | 上下文感知 SQL 注入 Payload 构造，多方言预设、WAF 配置与编辑器自动补全 |
| Web 安全 | `manual-sqli` | ManualSQLi | Repeater 风格手动 SQL 注入请求测试台 |
| Web 安全 | `xss` | xss | 上下文感知 XSS Payload 构造、浏览器/过滤器差异与语法变形参考 |
| Web 安全 | `ssti` | ssti | 模板注入表达式变形、引擎上下文与利用链对比 |
| Web 安全 | `ssrf` | ssrf | SSRF URL 变形、过滤器假设验证与推荐策略 |
| Web 安全 | `upload` | upload | 文件上传载荷骨架变形、解析差异速查与导出 |
| 代码审计 | `audit` | audit | 静态代码审计、调用图可视化与 source→sink 路径分析 |
| 命令构造 | `bash-evasiv` | bash-evasiv | Bash 命令混淆变体与 PHP 无字母自增马构造 |
| 命令构造 | `deser` | deser | 反序列化对象图构造与多语言载荷生成 |
| 命令构造 | `postexp` | postexp | 后渗透命令/API 骨架构造与中间件知识速查 |

## 项目结构

```
ClaudToolbox/
├── launcher.py                 # 顶层启动脚本（源码运行 / Flatpak 共用）
├── pyproject.toml              # 项目元数据与 claud-toolbox 命令入口
├── requirements.txt            # 统一依赖（覆盖全部 15 个工具）
├── LICENSE                     # MIT
├── icon/
│   ├── claud-toolbox.svg       # 矢量图标源文件
│   └── hicolor/                # 16/32/48/64/128/256/512 + scalable 图标
├── packaging/
│   ├── org.claudtool.ClaudToolbox.yaml          # Flatpak manifest
│   ├── org.claudtool.ClaudToolbox.desktop       # 桌面入口
│   ├── org.claudtool.ClaudToolbox.metainfo.xml  # AppStream 元数据
│   ├── claud-toolbox                            # Flatpak 沙箱内启动脚本
│   └── build-flatpak.sh                         # 一键构建/安装脚本
├── toolbox/
│   ├── cli.py                  # CLI 入口：启动器 / --list / --check / --tool
│   ├── catalog.py              # 15 个工具元数据
│   ├── runner.py               # 子进程命令与环境构造
│   ├── launcher.py             # Qt 6 工具箱主窗口
│   └── qt_support.py           # 共享 Qt 辅助（glib 预加载、深色调色板、字体缩放、样式）
├── tools/                      # 15 个工具的完整源码（保留各自测试与文档）
├── _qtlibs/                    # 共享 Qt/glib 预加载库
└── tests/                      # 工具箱自身测试
```

> **recon-tui 自带工具**：`requirements.txt` 会安装固定版本 `dirsearch==0.4.3.post1`
>（以及其依赖的 `setuptools<81`）。`tools/recon-tui/recon_tui/bundle/dirsearch/dirsearch`
> 提供随包启动脚本，`runner.py` 会把统一 venv 的 `bin` 加入子进程 `PATH` 并设置
> `RECON_TUI_PYTHON`，因此目录发现默认即可使用 dirsearch；PyInstaller 打包时
> `scripts/build.sh` 会把它替换为嵌入的单文件可执行程序。

## 快速开始（源码运行）

要求：Linux x86_64、Python 3.11+（已在 Python 3.12 验证）、可用图形会话（X11 或 Wayland）。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m toolbox
```

也可以安装为可编辑包后使用命令：

```bash
.venv/bin/python -m pip install -e .
.venv/bin/claud-toolbox
```

### 命令行选项

```bash
.venv/bin/python -m toolbox --list          # 列出 15 个工具
.venv/bin/python -m toolbox --check         # 校验工具目录与 PySide6 依赖
.venv/bin/python -m toolbox --version
.venv/bin/python -m toolbox --tool heap     # 直接启动指定工具（绕过启动器窗口）
.venv/bin/python -m toolbox --tool vol3 /path/to/memory.raw
.venv/bin/python -m toolbox heap            # 等价写法
.venv/bin/python -m toolbox --tool taint /path/to/binary
```

每个工具也可以单独在 `tools/<工具目录>` 中运行，例如：

```bash
cd tools/heap-tui && ../../.venv/bin/python -m heap_tui
cd tools/vol3-tui && PYTHONPATH=src ../../.venv/bin/python -m vol3_tui /path/to/image.raw
```

## 运行测试

```bash
# 工具箱自身测试
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests

# 各工具测试（在对应工具目录内）
cd tools/heap-tui && PYTHONPATH=. ../../.venv/bin/python -m pytest
```

## 打包为 Flatpak

仓库已包含完整 Flatpak 配方：

- `packaging/org.claudtool.ClaudToolbox.yaml`：基于 `org.freedesktop.Platform/Sdk 24.08`，
  构建阶段通过 pip 安装统一依赖（含 recon 所需的 dnspython / cryptography / dirsearch）到
  `/app/lib/claud-toolbox/site-packages`，
  安装启动器、15 个工具源码、`_qtlibs`、图标、desktop 文件与 AppStream 元数据。
- `packaging/build-flatpak.sh`：自动添加 flathub、安装运行库/SDK、构建并安装到 `--user`。
- 沙箱权限：Wayland/X11 显示、共享内存、GPU（`--device=dri`）、`--share=network`
  （仅 `ManualSQLi` 手动发送已授权请求需要）；**不开放 `--filesystem=home`**，
  无法直接访问宿主机用户主目录，选择外部输入文件依赖 XDG desktop portal 文件选择器，
  或先将文件复制到应用自己的目录中。
- **数据持久化**：`packaging/claud-toolbox` 启动脚本把所有工具产生的配置、缓存、会话、
  预设和默认导出文件统一持久化在 Flatpak 应用目录：
  - `~/.var/app/org.claudtool.ClaudToolbox/home/`：工具使用的 `HOME`（如 `home/.recon-tui/`、
    `home/.manualsqi/`、`home/.algotrace-tui/`、`home/.taint-tui/`、`home/.audit-tui/`、
    `home/.bash-evasiv-tui/` 以及各工具预设目录，输入文件也可临时放到此处）；
  - `~/.var/app/org.claudtool.ClaudToolbox/exports/`：`recon`、`upload`、`deser` 等
    导出对话框相对路径的默认目录（`CLAUD_TOOLBOX_EXPORT_DIR`）；
  - `~/.var/app/org.claudtool.ClaudToolbox/{config,data,cache,state}/`：`XDG_*` 目录，
    例如 `vol3` 的 `config/vol3-tui/config.toml` 与 `presets.json`、`vol3-tui-exports/`。
  卸载 Flatpak 时可保留该目录；如需彻底清理，手动删除
  `~/.var/app/org.claudtool.ClaudToolbox/` 即可。

在装有 `flatpak` 与 `flatpak-builder` 的宿主机上执行：

```bash
chmod +x packaging/build-flatpak.sh
./packaging/build-flatpak.sh            # 构建并安装到当前用户
flatpak run org.claudtool.ClaudToolbox
./packaging/build-flatpak.sh --bundle   # 额外导出 org.claudtool.ClaudToolbox.flatpak
```

> 说明：若只想在另一台机器安装 bundle：`flatpak install --user ./org.claudtool.ClaudToolbox.flatpak`。
> 首次构建需要联网下载 Freedesktop runtime/SDK 与 Python wheels。
> 部分发行版上 Qt 6 的 xcb 平台插件需要 `xcb-util-cursor`；若 X11 下无法启动，
> 可改用 Wayland 会话或确保运行时包含 `libxcb-cursor.so.0`。

## 上传到 GitHub

仓库已在本地初始化 git 并完成首次提交。上传步骤：

```bash
# 1. 在 GitHub 新建空仓库（不要勾选 README / .gitignore / License）
# 2. 关联远程并推送
git remote add origin https://github.com/<你的用户名>/ClaudToolbox.git
git branch -M main
git push -u origin main
```

推送前建议把以下占位符替换为你的信息：

- `packaging/org.claudtool.ClaudToolbox.metainfo.xml` 中的
  `https://github.com/your-name/ClaudToolbox` 链接；
- 如需更改 Flatpak 应用 ID（`org.claudtool.ClaudToolbox`），同步修改
  manifest、desktop、metainfo、图标文件名、`toolbox/__init__.py` 与 `toolbox/cli.py` 中的路径。

## 免责声明

本项目所有工具仅用于**已获得明确授权的安全测试、教学与实验环境**。
工具只辅助手工构造 Payload / 命令骨架 / 分析笔记，不自动扫描或攻击目标；
使用者应自行确保对目标系统的测试授权，并遵守当地法律法规。
