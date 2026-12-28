"""Category F — backslash and line-continuation techniques."""

from __future__ import annotations

from .base import Obfuscator
from .helpers import ALL_SHELLS, require_nonempty, transform_safe_words

CATEGORY = "反斜杠与换行类"


class BackslashEscape(Obfuscator):
    id = "backslash_escape"
    name = "逐字符反斜杠转义"
    category = CATEGORY
    description = "在每个安全裸词字符前添加反斜杠，如 cat → \\c\\a\\t。"
    principle = "未加引号的反斜杠在 Shell 解析时被消去，只保留被转义字符本身。"
    example = ""
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "dollar_filtered",
        "brace_filtered",
        "dot_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "length_limit",
        "regex_waf",
    ]
    requires = []
    risk_note = "反斜杠本身仍大量出现；只转义安全裸词，避免破坏变量、通配符与重定向。"
    avoid_when = ["backslash_filtered"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return transform_safe_words(command, lambda word: "".join("\\" + char for char in word))


class LineContinuation(Obfuscator):
    id = "line_continuation"
    name = "反斜杠+换行（每 2 字符）"
    category = CATEGORY
    description = "在安全裸词内每两个字符插入一次反斜杠+真实换行。"
    principle = "Shell 在词法分析前删除反斜杠-换行对，因此单词保持原样，但签名被换行打断。"
    example = ""
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "dollar_filtered",
        "brace_filtered",
        "dot_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "length_limit",
        "regex_waf",
    ]
    requires = []
    risk_note = "输出包含真实换行与反斜杠；若过滤器删除/折叠换行而非整行处理，可能破坏命令。仅变换安全裸词。"
    avoid_when = ["newline_filtered", "backslash_filtered"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)

        def transform(word: str) -> str:
            chunks = [word[index : index + 2] for index in range(0, len(word), 2)]
            return "\\\n".join(chunks)

        return transform_safe_words(command, transform)


class EveryCharContinuation(Obfuscator):
    id = "line_continuation_every"
    name = "反斜杠+换行（每字符）"
    category = CATEGORY
    description = "在每个安全裸词字符之间插入反斜杠+真实换行。"
    principle = "与每 2 字符版本相同，但拆分粒度更细，打断更短的连续签名。"
    example = ""
    shell_compatibility = ALL_SHELLS
    applicable_when = [
        "semicolon_filtered",
        "pipe_filtered",
        "ampersand_filtered",
        "single_quote_filtered",
        "double_quote_filtered",
        "quotes_filtered",
        "dollar_filtered",
        "brace_filtered",
        "dot_filtered",
        "digits_filtered",
        "uppercase_filtered",
        "keyword_blacklist",
        "command_blacklist",
        "path_blacklist",
        "regex_waf",
    ]
    requires = []
    risk_note = "输出很长且含大量换行/反斜杠；任何会预先折叠空白或删除反斜杠的过滤器都会破坏命令。"
    avoid_when = ["newline_filtered", "backslash_filtered", "length_limit"]

    def obfuscate(self, command: str) -> str:
        require_nonempty(command)
        return transform_safe_words(command, lambda word: "\\\n".join(word))
