"""Category B — quoting techniques."""

from __future__ import annotations

from .base import Obfuscator
from .helpers import (
    ALL_SHELLS,
    empty_quote_insert,
    modify_first_command_word,
    quote_split,
    require_nonempty,
    transform_safe_words,
)

CATEGORY = "引号类"


class SingleQuoteSplit(Obfuscator):
    id = "quote_single"
    name = "单引号拆分"
    category = CATEGORY
    description = "在路径分段的奇数位字符两侧插入单引号；拼接后仍是原词。"
    principle = "c'a't 在 Shell 解析后还原为 cat，同时打断连续的关键字/路径签名。"
    example = ""
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "double_quote_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "brace_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "length_limit",
        "regex_waf",
    ]
    requires = []
    risk_note = "只变换不含引号、通配符、变量的裸词；连续多字符签名可能仍部分可见。"
    avoid_when = ["single_quote_filtered", "quotes_filtered"]
    recommend_ranks = {"length_limit": 3, "regex_waf": 2}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return transform_safe_words(command, lambda word: quote_split(word, "'"))


class DoubleQuoteSplit(Obfuscator):
    id = "quote_double"
    name = "双引号拆分"
    category = CATEGORY
    description = "在路径分段的奇数位字符两侧插入双引号。"
    principle = "双引号与相邻字面量拼接后仍是一个词，效果等同单引号拆分。"
    example = ""
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "single_quote_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "brace_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "length_limit",
        "regex_waf",
    ]
    requires = []
    risk_note = "双引号内会进行 $、反引号与反斜杠展开；本实现只包裹纯字母数字字符，故安全。"
    avoid_when = ["double_quote_filtered", "quotes_filtered"]
    recommend_ranks = {"single_quote_filtered": 1, "length_limit": 4}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return transform_safe_words(command, lambda word: quote_split(word, '"'))


class MixedQuoteSplit(Obfuscator):
    id = "quote_mixed"
    name = "混合引号拆分"
    category = CATEGORY
    description = "逐个单词交替使用单引号和双引号进行拆分。"
    principle = "避免依赖单一引号字符，绕过只针对一种引号的规则。"
    example = ""
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "brace_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "length_limit",
        "regex_waf",
    ]
    requires = []
    risk_note = "只包裹纯字母数字字符；相邻单词可能仍含未使用的引号类型。"
    avoid_when = ["single_quote_filtered", "double_quote_filtered", "quotes_filtered"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        counter = 0

        def transform(word: str) -> str:
            nonlocal counter
            quote = "'" if counter % 2 == 0 else '"'
            counter += 1
            return quote_split(word, quote)

        return transform_safe_words(command, transform)


class EmptyQuotes(Obfuscator):
    id = "quote_empty"
    name = "空引号插入"
    category = CATEGORY
    description = "在每个路径分段的首字符后插入空单引号（''）。"
    principle = "空字符串不影响拼接结果，但会打断 cat、passwd 等连续签名。"
    example = "c''at /e''tc/p''asswd"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "double_quote_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "brace_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "length_limit",
        "regex_waf",
    ]
    requires = []
    risk_note = "依赖单引号；空引号本身不改变参数，但若规则直接删除引号仍可能暴露连续文本。"
    avoid_when = ["single_quote_filtered", "quotes_filtered"]
    recommend_ranks = {"length_limit": 6}

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return transform_safe_words(command, empty_quote_insert)


class QuoteWholeWords(Obfuscator):
    id = "quote_wrap"
    name = "单词整体加引号"
    category = CATEGORY
    description = "给每个安全裸词整体套上单引号，包括命令名和路径。"
    principle = "引号在 Shell 解析中被移除，参数内容保持不变。"
    example = "'cat' '/etc/passwd'"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "backslash_filtered",
        "dollar_filtered",
        "brace_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "regex_waf",
    ]
    requires = []
    risk_note = "会阻止这些词的路径扩展与通配符展开；已跳过通配符/变量/保留字词。"
    avoid_when = ["single_quote_filtered", "quotes_filtered"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return transform_safe_words(command, lambda word: "'" + word + "'")


class BacktickEcho(Obfuscator):
    id = "backtick_echo"
    name = "反引号命令替换还原"
    category = CATEGORY
    description = "把首个命令词替换为 `echo 命令词`，运行时经命令替换还原。"
    principle = "命令名不以连续明文参与执行，而由 echo 的输出提供。"
    example = "`echo cat` /etc/passwd"
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "double_quote_filtered",
        "backslash_filtered",
        "brace_filtered",
        "digits_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "regex_waf",
    ]
    requires = ["echo"]
    risk_note = "依赖 echo；反引号内不能安全包含单引号。仅替换首个裸命令词，目标环境需能解析反引号命令替换。"
    avoid_when = ["dollar_filtered"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return modify_first_command_word(command, lambda word: f"`echo {word}`")
