# 预设扩展示例

这些文件演示 `upload-tui` 的分层预设格式。将它们复制到以下任一位置后重启 TUI：

- 项目级：`<project>/presets/`（默认是启动目录下的 `presets/`）
- 用户级：`~/.upload-tui/`（可用 `--user-dir` 改变）

加载顺序为内置预设 → 项目 `presets/` → 用户目录；同名条目的后加载层优先，内置 `transforms` id 不可被覆盖，重复的自定义 id 由后加载层覆盖。

| 文件 | 内容 |
| --- | --- |
| `transforms.yaml` | 声明式纯函数变换：文件名/内容前后缀、替换、扩展名、`content_type_set`、`magic_prefix` 等；只操作骨架文本/字节，不加载或执行代码 |
| `assumptions.yaml` | `FilterAssumption`（推荐技术、互斥假设、互斥技术） |
| `strategies.yaml` | 策略链（引用的 transform id 需存在） |
| `templates.yaml` | `templates` 与 `completions`；插入时保留占位符 |
| `webshell.yaml` | 追加函数名候选与 `CodeSnippet` 参考骨架 |

例如，只复制 `examples/transforms.yaml` 到 `~/.upload-tui/transforms.yaml`，重启后在左栏“绕过技术”的自定义组/扩展名分组中能看到“自定义 · 追加 .example”；勾选 `PHP 扩展名黑名单` 假设后，推荐列表也会出现它（标注“适用假设”）。
