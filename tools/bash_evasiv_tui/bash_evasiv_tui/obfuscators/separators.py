"""Category I — separators, grouping, and chaining."""

from __future__ import annotations

from .base import ObfuscationError, Obfuscator
from .helpers import (
    ALL_SHELLS,
    replace_separator_groups,
    require_nonempty,
)

CATEGORY = "分隔符与连接类"


class SemicolonToNewline(Obfuscator):
    id = "semicolon_to_newline"
    name = "换行替代分号"
    category = CATEGORY
    description = "把命令之间顶层的分号替换为换行。"
    principle = "换行与分号一样是 Shell 的命令分隔符，且在引号外不参与词分割。"
    example = "cat /etc/passwd\nwhoami"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "ampersand_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "dollar_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "只替换两个命令之间的分号；行尾分号保留。输出包含真实换行，空格/空白过滤规则可能命中；case 语句的 ;; 不在此技术处理范围。"
    avoid_when = ["newline_filtered"]
    recommend_ranks = {"semicolon_filtered": 1}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return replace_separator_groups(command, {";"}, "\n")


class NewlineToSemicolon(Obfuscator):
    id = "newline_to_semicolon"
    name = "分号替代换行"
    category = CATEGORY
    description = "把命令之间顶层的换行替换为分号。"
    principle = "分号在引号外与换行等价地分隔简单命令，适合目标会折叠或过滤换行的场景。"
    example = "cat /etc/passwd;whoami"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "newline_filtered",
        "ampersand_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "dollar_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "只替换两个命令之间的换行；末尾换行与引号内的换行保留。会引入字面分号。"
    avoid_when = ["semicolon_filtered"]
    recommend_ranks = {"newline_filtered": 1}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return replace_separator_groups(command, {"\n"}, ";")


class SeparatorToAnd(Obfuscator):
    id = "separator_to_and"
    name = "&& 替代分号/换行"
    category = CATEGORY
    description = "把命令之间的分号或换行替换为 &&。"
    principle = "&& 是命令连接符；后一条只在（且仅在前一条成功时）执行。"
    example = "cat /etc/passwd&&whoami"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "newline_filtered",
        "semicolon_filtered",
        "pipe_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "backslash_filtered",
        "brace_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "语义仅为条件执行：若前一条失败，后一条不会运行；与原分号/换行的无条件顺序执行不完全等价，请确认测试意图。"
    avoid_when = ["ampersand_filtered"]
    recommend_ranks = {"newline_filtered": 2, "semicolon_filtered": 2}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return replace_separator_groups(command, {";", "\n"}, "&&")


class SeparatorToOr(Obfuscator):
    id = "separator_to_or"
    name = "|| 替代分号/换行"
    category = CATEGORY
    description = "把命令之间的分号或换行替换为 ||。"
    principle = "|| 是逻辑或连接符；后一条只在前一条失败时执行。"
    example = "cat /etc/passwd||whoami"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "newline_filtered",
        "semicolon_filtered",
        "pipe_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "backslash_filtered",
        "brace_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "条件执行改变流程：后一条只在前一条失败时运行，不等价于无条件顺序执行。"
    avoid_when = ["ampersand_filtered"]
    recommend_ranks = {"newline_filtered": 3, "semicolon_filtered": 4}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return replace_separator_groups(command, {";", "\n"}, "||")


class SeparatorToPipe(Obfuscator):
    id = "pipe_separator"
    name = "| 管道替代分号/换行"
    category = CATEGORY
    description = "把命令之间的分号或换行替换为管道符。"
    principle = "用管道连接两条简单命令，使它们出现在同一个管道上下文。"
    example = "cat /etc/passwd|whoami"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "newline_filtered",
        "semicolon_filtered",
        "ampersand_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "backslash_filtered",
        "brace_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "这会把前一条的输出接到后一条的标准输入，并让两者并发执行；不保证等价于独立顺序执行，仅适合你确实需要管道语义的场景。"
    avoid_when = ["pipe_filtered"]
    recommend_ranks = {"newline_filtered": 4, "semicolon_filtered": 5}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return replace_separator_groups(command, {";", "\n"}, "|")


class SubshellWrap(Obfuscator):
    id = "subshell_wrap"
    name = "子 Shell 包裹"
    category = CATEGORY
    description = "用一对圆括号包住整条命令，使其在子 Shell 中执行。"
    principle = "( list ) 在新子 Shell 中执行列表，不向父 Shell 传播 cd、变量等状态变化。"
    example = "(cat /etc/passwd)"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "dot_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "子 Shell 不保留 cd/变量修改/退出状态（退出码仍会返回）；对需要影响父 Shell 状态的命令不等价。"
    recommend_ranks = {"semicolon_filtered": 3}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        if command.strip() == "":
            raise ObfuscationError("命令为空。")
        return "(" + command + ")"


class BraceGroupWrap(Obfuscator):
    id = "brace_group_wrap"
    name = "大括号命令组"
    category = CATEGORY
    description = "用 { ...; } 在当前 Shell 中分组执行，命令之间用分号或换行终止。"
    principle = "{ list; } 在当前执行环境中执行列表，语法要求 { 后和 } 前有分隔。"
    example = "{ cat /etc/passwd; }"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "ampersand_filtered",
        "double_quote_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "regex_waf",
    ]
    requires = []
    risk_note = "花括号组使用分号或换行；不隔离 cd/变量修改。输出包含字面空格与分号/换行。"
    avoid_when = ["brace_filtered"]
    recommend_ranks = {"semicolon_filtered": 6}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        body = command.rstrip("\n")
        if not body.strip():
            raise ObfuscationError("命令为空。")
        # A comment at end of line would swallow ";" and "}", so use newline
        # termination for commands containing '#', existing newlines, or a
        # trailing control operator.
        if "#" in body or "\n" in body or body.rstrip().endswith("&"):
            return "{ " + body + "\n}"
        return "{ " + body.strip() + "; }"


class BackgroundWrap(Obfuscator):
    id = "background_wrap"
    name = "& 后台执行"
    category = CATEGORY
    description = "在整条命令末尾追加 &，让 Shell 把它放入后台任务。"
    principle = "& 是异步列表终止符，改变命令的连接/调度形式，不改变命令本身。"
    example = "cat /etc/passwd&"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "regex_waf",
    ]
    requires = []
    risk_note = "会异步执行并改变作业控制/退出码/输出时序，并不是严格的同步等价；在非交互环境可能立即返回。同时输出含 &。"
    avoid_when = ["ampersand_filtered"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return command.rstrip() + "&"
