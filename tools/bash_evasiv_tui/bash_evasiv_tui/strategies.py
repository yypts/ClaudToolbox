"""One-click technique-chain presets. Presets only fill the chain, never run."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class StrategyPreset:
    id: str
    name: str
    steps: tuple[str, ...]
    description: str
    suitable_for: str


STRATEGIES: list[StrategyPreset] = [
    StrategyPreset(
        "space_keyword", "空格+关键字绕过",
        ("quote_single", "space_ifs_braces", "var_unset"),
        "单引号拆分打断关键字，再用 ${IFS} 去掉空格，最后插入未初始化变量。",
        "空格和命令名同时被过滤",
    ),
    StrategyPreset(
        "no_quotes_no_space", "无引号无空格（ANSI-C 方案）",
        ("ansi_hex", "space_tab_ansi"),
        "ANSI-C 十六进制引用后，用 $'\\t' 设置 IFS 并以 $IFS 替换空格。",
        "引号与空格均被过滤（注意 ANSI-C 自身仍含单引号；若拦截 $'...' 请用 Base64 替代方案）",
    ),
    StrategyPreset(
        "no_quotes_no_space_b64", "无引号无空格（Base64 替代）",
        ("b64_basic", "space_ifs_braces"),
        "Base64 包装后用 ${IFS} 替换包装命令中的空格；输出不含引号。",
        "引号与空格都被过滤的备选链",
    ),
    StrategyPreset(
        "url_reverse", "反向 URL 编码",
        ("url_rev",),
        "先做百分号 URL 编码，再反转编码串；运行时 rev 还原、sed 转义，经 bash printf %b 解码后执行。",
        "WAF 只匹配百分号编码、只反转或只做单层文本特征的场景；需要 Bash 与 rev/sed",
    ),
    StrategyPreset(
        "php_increment", "PHP 无字母数字自增马",
        ("php_increment",),
        "输入完整 PHP 调用片段（如 assert($_POST['_']) 或 system($_POST['cmd'])），"
        "解析函数名、超全局与参数键，生成完全不含 ASCII 字母/数字的自增 payload。",
        "PHP 参数/求值上下文中隐藏函数名、超全局名与参数键；eval 映射为 PHP 7 的 ASSERT",
    ),
    StrategyPreset(
        "encoding_exec", "编码执行",
        ("b64_basic",),
        "整条命令 Base64，解码后交给 bash；用于签名检测强但目标有 base64 的场景。",
        "关键字/命令黑名单，目标有 base64",
    ),
    StrategyPreset(
        "double_encoding", "双层编码",
        ("b64_double",),
        "Double Base64 运行时解码两次；绕过只做一次解码的过滤器。",
        "单次解码过滤",
    ),
    StrategyPreset(
        "wildcard_var_path", "通配符+变量路径",
        ("glob_qmark", "var_slice_path"),
        "? 替换路径字符后，用 ${HOME:0:1} 切片替换目录分隔符；变量替换后通配符仍在执行时展开。",
        "路径和关键字黑名单",
    ),
    StrategyPreset(
        "short_length", "短长度优先",
        ("quote_single", "space_ifs_dollar9"),
        "引号拆分后用 $IFS$9 去除空格，体积较小。",
        "长度限制",
    ),
    StrategyPreset(
        "case_transform", "大小写变换",
        ("tr_case_herestring", "var_concat_command"),
        "tr 在运行时把大写命令名还原为小写，再存入变量执行；也可只保留 tr 步骤。",
        "大小写敏感规则、命令词黑名单",
    ),
    StrategyPreset(
        "multi_shell", "多层 Shell",
        ("bash_c_wrap", "quote_single", "space_ifs_braces"),
        "先套一层 bash -c，再尝试引号拆分与 ${IFS} 变形。",
        "命令黑名单与简单正则规则（外层字符串仍含明文，需人工微调）",
    ),
    StrategyPreset(
        "no_semicolon_chain", "无分号链式",
        ("semicolon_to_newline", "separator_to_and", "subshell_wrap"),
        "分号→换行→&&，最后包进子 Shell。仅在输入含多条命令时前两步有可见效果。",
        "分号被过滤，且接受 && 的条件执行语义",
    ),
    StrategyPreset(
        "process_sub", "进程替换",
        ("bash_process_sub", "space_ifs_braces"),
        "用 bash <(printf ...) 生成脚本，再用 ${IFS} 去掉外层空格；进程替换依赖 Bash/Zsh。",
        "无空格传参、命令黑名单",
    ),
    StrategyPreset(
        "brace_space", "大括号无空格",
        ("brace_expand",),
        "把简单命令词整体放进 {a,b,c} 展开，输出无空格；依赖 Bash/Zsh。",
        "空格被过滤且命令为简单裸词",
    ),
]

STRATEGY_BY_ID = {item.id: item for item in STRATEGIES}
