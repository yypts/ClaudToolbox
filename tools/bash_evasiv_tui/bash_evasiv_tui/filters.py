"""Filter hypotheses and their human-readable guidance."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FilterHypothesis:
    id: str
    name: str
    description: str
    advice: str


FILTERS: list[FilterHypothesis] = [
    FilterHypothesis(
        "space_filtered", "空格被过滤",
        "规则移除或拒绝字面空格（0x20）。",
        "优先用 ${IFS}、$IFS$9、$'\\t' IFS、大括号展开、< 重定向或 xargs 替代。",
    ),
    FilterHypothesis(
        "tab_filtered", "制表符被过滤",
        "规则移除或拒绝字面 Tab（0x09）。",
        "使用 ${IFS}、$IFS$9、大括号展开；$'\\t' 只在运行时设置 IFS，输出不含字面 Tab。",
    ),
    FilterHypothesis(
        "newline_filtered", "换行被过滤",
        "规则移除或拒绝字面换行（0x0A）。",
        "将命令间的换行改为分号、&&、|| 或管道，并用子 Shell 隔离作用域。",
    ),
    FilterHypothesis(
        "semicolon_filtered", "分号被过滤",
        "规则移除或拒绝 ;。",
        "把命令间分隔符改为换行、&&、|| 或管道；用子 Shell 包裹；避免赋值语句中的分号。",
    ),
    FilterHypothesis(
        "pipe_filtered", "管道被过滤",
        "规则移除或拒绝 |。",
        "避免依赖管道的 Base64/tr/xargs 包装；改用子 Shell、分号/换行或 &&。当前注册表没有对任意管道语义保持的通用替换，含管道的输入需人工改写。",
    ),
    FilterHypothesis(
        "ampersand_filtered", "& 被过滤",
        "规则移除或拒绝 &（含 &&）。",
        "用分号、换行或管道替代命令连接；避免后台执行和 &&/||。",
    ),
    FilterHypothesis(
        "single_quote_filtered", "单引号被过滤",
        "规则移除或拒绝单引号 '。",
        "优先双引号拆分、Base64、变量拼接；ANSI-C 的 $'...' 也含单引号字面量，仅在规则放行 ANSI-C 引用时使用。",
    ),
    FilterHypothesis(
        "double_quote_filtered", "双引号被过滤",
        "规则移除或拒绝双引号 \"。",
        "使用单引号拆分、ANSI-C、通配符或 Base64。",
    ),
    FilterHypothesis(
        "quotes_filtered", "单双引号均被过滤",
        "规则移除或拒绝两种引号字符。",
        "Base64、变量拼接、${IFS}、通配符、反斜杠转义；ANSI-C 仍会输出单引号，需要确认规则是否拦截 $'...'。",
    ),
    FilterHypothesis(
        "backslash_filtered", "反斜杠被过滤",
        "规则移除或拒绝反斜杠 \\。",
        "使用引号拆分、通配符、变量插入、Base64；避免 ANSI-C 与反斜杠转义。",
    ),
    FilterHypothesis(
        "dollar_filtered", "美元符 $ 被过滤",
        "规则移除或拒绝 $（变量、命令替换、ANSI-C 都依赖它）。",
        "使用通配符、引号拆分、反斜杠转义或外部包装器（注意其引号/管道仍会命中其他规则）；Base64 + bash -c 仍依赖引号但不需要 $。",
    ),
    FilterHypothesis(
        "brace_filtered", "花括号 {} 被过滤",
        "规则移除或拒绝 { 和 }。",
        "使用 $IFS$9、? 通配、printf、变量赋值拼接；避免 ${IFS}、大括号展开、Shell 数组。",
    ),
    FilterHypothesis(
        "slash_filtered", "斜杠 / 被过滤",
        "规则移除或拒绝 /。",
        "用 ${HOME:0:1} 变量切片构造 /、cd 后使用相对路径；避免完整绝对路径。",
    ),
    FilterHypothesis(
        "dot_filtered", "点号 . 被过滤",
        "规则移除或拒绝 .。",
        "用 ? 单字符通配替代路径中的点；避免 ../ 相对路径（其仍含点）。",
    ),
    FilterHypothesis(
        "digits_filtered", "数字被过滤",
        "规则移除或拒绝 0-9。",
        "避免 Base64/xxd 的十六进制数字、数组索引和 $9；用 ${IFS}、引号拆分、rev/tr 等。",
    ),
    FilterHypothesis(
        "uppercase_filtered", "大写字母被过滤",
        "规则移除或拒绝 A-Z。",
        "保持全小写命令；可使用八进制 ANSI-C、引号拆分、${IFS}、变量拆分。",
    ),
    FilterHypothesis(
        "lowercase_filtered", "小写字母被过滤",
        "规则移除或拒绝 a-z。",
        "八进制 ANSI-C 不含字母；否则需要借助环境变量或外部命令，但 Shell 语法关键字很难完全无小写。",
    ),
    FilterHypothesis(
        "keyword_blacklist", "关键字黑名单",
        "规则匹配 cat、whoami、curl 等敏感词。",
        "拆分/编码关键字：引号拆分、通配符、Base64、变量拼接、rev/tr、ANSI-C；避免把关键字连续写出。",
    ),
    FilterHypothesis(
        "command_blacklist", "命令名黑名单",
        "规则匹配命令名，可能按完整词或前缀匹配。",
        "使用路径调用、command/env 前缀、Shell 包装器、编码或变量拆分。",
    ),
    FilterHypothesis(
        "path_blacklist", "路径黑名单",
        "规则匹配 /etc/passwd 等路径。",
        "用通配符、${HOME:0:1} 切片、cd 相对路径、Base64 或变量拆分；确认通配模式在目标上唯一匹配。",
    ),
    FilterHypothesis(
        "length_limit", "长度限制",
        "规则拒绝超过一定长度的输入；可在过滤面板设置上限。",
        "优先短技术：? 通配、$IFS$9、引号拆分；避免 Base64、hex 与多重编码。",
    ),
    FilterHypothesis(
        "regex_waf", "WAF 正则匹配",
        "规则用正则匹配特征串或结构。",
        "组合引号 + 通配符 + 变量/IFS，打断连续关键字与结构；避免单层 Base64 的固定特征。",
    ),
    FilterHypothesis(
        "case_sensitive", "大小写敏感规则",
        "规则只匹配特定大小写形式。",
        "用 tr 切换命令词大小写（运行时还原），或混用大小写/编码。",
    ),
    FilterHypothesis(
        "http_body_filtered", "仅检查请求体",
        "过滤器只检查 HTTP 请求体，不检查 URL 参数/头部等上下文。",
        "仅提示：本工具不发送网络请求，也不实现头部/参数传递；请结合授权测试环境自行决定载荷位置。",
    ),
]

FILTER_BY_ID = {item.id: item for item in FILTERS}
FILTER_IDS = [item.id for item in FILTERS]

# Recommendations that are explicitly named in the product specification.
# The registry/recommender still derives its candidate set from each
# obfuscator's applicable_when; this map only controls presentation order for
# a handful of acceptance-critical assumptions.
REQUIRED_RECOMMENDATIONS = {
    "space_filtered": [
        "space_ifs_braces", "space_ifs_dollar9", "space_tab_ansi",
        "brace_expand", "space_redirect", "space_xargs",
    ],
    "single_quote_filtered": [
        "quote_double", "ansi_hex", "var_string_concat", "b64_basic",
    ],
}
