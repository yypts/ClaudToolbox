# 打包

`packaging/audit-tui.spec` 构建单文件控制台程序，默认把 `tree-sitter-language-pack`
的固定版本（0.7.2）及其全部语言绑定打进可执行文件，运行时不会下载语法库。
`audit-tui` 的目标代码分析能力不依赖构建机上的项目源码。

```bash
python3 scripts/build.py
# 产物: dist/audit-tui（Windows 为 dist/audit-tui.exe）
```

如果想复用已有虚拟环境，设置 `AUDIT_TUI_BUILD_VENV=/path/to/venv`。
打包过程需要联网安装 PyInstaller 和 `[treesitter]` 额外依赖；打包后的程序自身
不联网、不执行被审计项目，符合工具运行时的安全边界。

可执行文件与构建平台/架构绑定，请在目标平台重新构建。打包完成后可用
`dist/audit-tui --version` 和 `dist/audit-tui examples/express-demo` 验证。
