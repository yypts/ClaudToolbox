"""Filter-rule scopes: which command fragment and which pipeline stage is checked.

A filter hypothesis can be constrained in two independent dimensions:

* fragment: the whole command, command words, arguments, paths, operators, or
  quoted text;
* stage: the final preview (default), the original input, every step output, or
  every stage.

The implementation is deliberately text based. It never executes a command; it
uses the same quote-aware lexer as the obfuscators to carve up generated text.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from .obfuscators.helpers import (
    ASSIGNMENT_RE,
    REDIRECT_OPS,
    RESERVED_WORDS,
    SEPARATOR_OPS,
    is_path_word,
    lex_shell,
)

FRAGMENTS: list[tuple[str, str]] = [
    ("whole", "整条命令"),
    ("command_name", "命令名"),
    ("arguments", "参数"),
    ("paths", "路径"),
    ("operators", "分隔符/运算符"),
    ("quoted", "引号内内容"),
]
STAGES: list[tuple[str, str]] = [
    ("final", "最终预览"),
    ("original", "原始输入"),
    ("each_step", "每步输出"),
    ("all", "所有阶段"),
]
FRAGMENT_LABELS = dict(FRAGMENTS)
STAGE_LABELS = dict(STAGES)
FRAGMENT_IDS = {item[0] for item in FRAGMENTS}
STAGE_IDS = {item[0] for item in STAGES}

# Filters whose rules are literal string/character checks. Other filters are
# abstract (keyword lists, command/path blacklists, regex engines, ...) and are
# handled through technique metadata coverage in the recommender.
CONCRETE_FILTER_IDS = {
    "space_filtered",
    "tab_filtered",
    "newline_filtered",
    "semicolon_filtered",
    "pipe_filtered",
    "ampersand_filtered",
    "single_quote_filtered",
    "double_quote_filtered",
    "quotes_filtered",
    "backslash_filtered",
    "dollar_filtered",
    "brace_filtered",
    "slash_filtered",
    "dot_filtered",
    "digits_filtered",
    "uppercase_filtered",
    "lowercase_filtered",
    "length_limit",
}

ANSI_C_RE = re.compile(r"\$'(?:\\.|[^'\\])*'")


@dataclass(frozen=True)
class FilterScope:
    fragment: str = "whole"
    stage: str = "final"

    def __post_init__(self) -> None:
        if self.fragment not in FRAGMENT_IDS:
            raise ValueError(f"未知的命令片段作用域: {self.fragment!r}")
        if self.stage not in STAGE_IDS:
            raise ValueError(f"未知的处理阶段作用域: {self.stage!r}")

    @property
    def option_value(self) -> str:
        return f"{self.fragment}@{self.stage}"

    @property
    def fragment_label(self) -> str:
        return FRAGMENT_LABELS[self.fragment]

    @property
    def stage_label(self) -> str:
        return STAGE_LABELS[self.stage]

    @property
    def label(self) -> str:
        return f"{self.fragment_label} · {self.stage_label}"

    @classmethod
    def parse(cls, value: str) -> "FilterScope":
        fragment, separator, stage = value.partition("@")
        if not separator:
            raise ValueError(f"无效的作用域选项: {value!r}")
        return cls(fragment=fragment, stage=stage)


DEFAULT_SCOPE = FilterScope()


def scope_options() -> list[tuple[str, str]]:
    """Options for the per-rule scope dropdown, in a stable order."""
    return [
        (f"{fragment_label} · {stage_label}", f"{fragment_id}@{stage_id}")
        for stage_id, stage_label in STAGES
        for fragment_id, fragment_label in FRAGMENTS
    ]


def get_scope(filter_id: str, scopes: dict[str, FilterScope] | None) -> FilterScope:
    if not scopes:
        return DEFAULT_SCOPE
    return scopes.get(filter_id, DEFAULT_SCOPE)


@dataclass(frozen=True)
class StageText:
    label: str
    text: str


def stage_texts(
    scope: FilterScope,
    *,
    final: str,
    source: str | None = None,
    step_outputs: list[str] | None = None,
) -> list[StageText]:
    """Return the stage texts the scope asks the conflict checker to inspect."""
    original = final if source is None else source
    if scope.stage == "original":
        return [StageText("原始输入", original)]
    if scope.stage == "final":
        return [StageText("最终预览", final)]
    if scope.stage == "each_step":
        if step_outputs is None:
            # Backward-compatible fallback for callers that only have a final
            # string: treat it as the sole step output.
            return [StageText("最终预览", final)]
        return [
            StageText(f"第 {index + 1} 步输出", text)
            for index, text in enumerate(step_outputs)
        ]
    if scope.stage == "all":
        texts = [StageText("原始输入", original)]
        if step_outputs is None:
            if final != original:
                texts.append(StageText("最终预览", final))
        else:
            texts.extend(
                StageText(f"第 {index + 1} 步输出", text)
                for index, text in enumerate(step_outputs)
            )
        return texts
    raise ValueError(f"未知的处理阶段作用域: {scope.stage!r}")


# ---------------------------------------------------------------------------
# Fragment extraction
# ---------------------------------------------------------------------------


def _segments(tokens: list) -> list[list[int]]:
    segments: list[list[int]] = [[]]
    for index, token in enumerate(tokens):
        if token.kind == "op" and (token.text in SEPARATOR_OPS or token.text in ("(", ")")):
            segments.append([])
        else:
            segments[-1].append(index)
    return segments


def _next_significant(tokens: list, index: int) -> int | None:
    for candidate in range(index + 1, len(tokens)):
        if tokens[candidate].kind not in ("space", "comment"):
            return candidate
    return None


def _previous_significant(tokens: list, index: int) -> int | None:
    for candidate in range(index - 1, -1, -1):
        if tokens[candidate].kind not in ("space", "comment"):
            return candidate
    return None


def _is_fd_prefix(tokens: list, index: int) -> bool:
    token = tokens[index]
    if token.kind != "word" or not token.text.isdigit():
        return False
    next_index = _next_significant(tokens, index)
    return (
        next_index is not None
        and tokens[next_index].kind == "op"
        and tokens[next_index].text in REDIRECT_OPS
    )


def _command_index(tokens: list, segment: list[int]) -> int | None:
    """First command word of a simple-command segment (best effort)."""
    skip_target = False
    for index in segment:
        token = tokens[index]
        if token.kind in ("space", "comment"):
            continue
        if token.kind == "op":
            skip_target = token.text in REDIRECT_OPS
            continue
        if token.kind != "word":
            continue
        if skip_target:
            skip_target = False
            continue
        if _is_fd_prefix(tokens, index):
            continue
        if ASSIGNMENT_RE.match(token.text) or token.text in RESERVED_WORDS:
            # Assignments and reserved words precede the actual command word.
            continue
        return index
    return None


def _command_and_argument_indices(tokens: list, segments: list[list[int]]) -> tuple[set[int], set[int]]:
    command_indices: set[int] = set()
    argument_indices: set[int] = set()
    for segment in segments:
        command_index = _command_index(tokens, segment)
        if command_index is None:
            continue
        command_indices.add(command_index)
        skip_target = False
        for index in segment:
            if index <= command_index:
                continue
            token = tokens[index]
            if token.kind == "op":
                skip_target = token.text in REDIRECT_OPS
                continue
            if token.kind != "word":
                continue
            if skip_target:
                skip_target = False
                continue
            argument_indices.add(index)
    return command_indices, argument_indices


def _strip_outer_quotes(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def _looks_like_path_token(raw: str) -> bool:
    candidates = [raw, _strip_outer_quotes(raw)]
    return any(is_path_word(candidate) for candidate in candidates)


def _quoted_contents(text: str) -> list[str]:
    parts: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\" and index + 1 < length:
            index += 2
            continue
        if char == "$" and index + 1 < length and text[index + 1] == "'":
            # ANSI-C quoting: escapes are significant inside the quotes.
            cursor = index + 2
            buffer: list[str] = []
            while cursor < length:
                if text[cursor] == "\\" and cursor + 1 < length:
                    buffer.append(text[cursor : cursor + 2])
                    cursor += 2
                elif text[cursor] == "'":
                    break
                else:
                    buffer.append(text[cursor])
                    cursor += 1
            parts.append("".join(buffer))
            index = cursor + 1 if cursor < length else length
            continue
        if char == "'":
            closing = text.find("'", index + 1)
            if closing == -1:
                parts.append(text[index + 1 :])
                break
            parts.append(text[index + 1 : closing])
            index = closing + 1
            continue
        if char == '"':
            cursor = index + 1
            buffer = []
            while cursor < length:
                if text[cursor] == "\\" and cursor + 1 < length:
                    buffer.append(text[cursor : cursor + 2])
                    cursor += 2
                elif text[cursor] == '"':
                    break
                else:
                    buffer.append(text[cursor])
                    cursor += 1
            parts.append("".join(buffer))
            index = cursor + 1 if cursor < length else length
            continue
        index += 1
    return parts


def extract_fragments(text: str, fragment: str) -> list[str]:
    """Extract the pieces of ``text`` selected by a fragment scope.

    A list is returned instead of one joined string so that separators inserted
    by this module can never trigger a literal-character filter (for example a
    space between two command names).
    """
    if fragment == "whole":
        return [text]
    if fragment == "quoted":
        return _quoted_contents(text)
    tokens = lex_shell(text)
    segments = _segments(tokens)
    if fragment == "operators":
        return [token.text for token in tokens if token.kind == "op"]
    if fragment == "paths":
        paths: list[str] = [
            token.text
            for token in tokens
            if token.kind == "word"
            and "'" not in token.text
            and '"' not in token.text
            and _looks_like_path_token(token.text)
        ]
        # Also inspect path-like words inside quoted strings, e.g.
        # bash -c 'cat /etc/passwd' or "cat /tmp/file".
        for quoted in _quoted_contents(text):
            try:
                words = shlex.split(quoted)
            except ValueError:
                words = quoted.split()
            for word in words:
                if is_path_word(word) and word not in paths:
                    paths.append(word)
        return paths
    command_indices, argument_indices = _command_and_argument_indices(tokens, segments)
    if fragment == "command_name":
        return [tokens[index].text for index in sorted(command_indices)]
    if fragment == "arguments":
        return [tokens[index].text for index in sorted(argument_indices)]
    raise ValueError(f"未知的命令片段作用域: {fragment!r}")


# ---------------------------------------------------------------------------
# Concrete rule checks
# ---------------------------------------------------------------------------


def _strip_ansi_c(text: str) -> str:
    return ANSI_C_RE.sub("", text)


def concrete_violation(filter_id: str, fragments: list[str], *, length_limit: int = 160) -> str | None:
    """Return a short Chinese violation description for literal filters."""
    if filter_id == "length_limit":
        total = sum(len(fragment) for fragment in fragments)
        if total > length_limit:
            return f"长度 {total} 超过上限 {length_limit}"
        return None
    char_rules: dict[str, tuple[str, str]] = {
        "space_filtered": (" ", "仍包含字面空格"),
        "tab_filtered": ("\t", "仍包含字面 Tab"),
        "newline_filtered": ("\n", "仍包含真实换行"),
        "semicolon_filtered": (";", "仍包含分号"),
        "pipe_filtered": ("|", "仍包含管道符 |"),
        "ampersand_filtered": ("&", "仍包含 &"),
        "backslash_filtered": ("\\", "仍包含反斜杠"),
        "dollar_filtered": ("$", "仍包含 $"),
        "slash_filtered": ("/", "仍包含斜杠 /"),
        "dot_filtered": (".", "仍包含点号 ."),
    }
    if filter_id in char_rules:
        needle, message = char_rules[filter_id]
        return message if any(needle in fragment for fragment in fragments) else None
    if filter_id in ("single_quote_filtered", "double_quote_filtered", "quotes_filtered"):
        for fragment in fragments:
            single_checked = _strip_ansi_c(fragment)
            has_single = "'" in single_checked
            has_double = '"' in fragment
            if filter_id == "single_quote_filtered" and has_single:
                return "仍包含单引号"
            if filter_id == "double_quote_filtered" and has_double:
                return "仍包含双引号"
            if filter_id == "quotes_filtered" and (has_single or has_double):
                return "仍包含引号"
        return None
    if filter_id == "brace_filtered":
        if any("{" in fragment or "}" in fragment for fragment in fragments):
            return "仍包含花括号"
        return None
    if filter_id == "digits_filtered":
        if any(re.search(r"[0-9]", fragment) for fragment in fragments):
            return "仍包含数字"
        return None
    if filter_id == "uppercase_filtered":
        if any(re.search(r"[A-Z]", fragment) for fragment in fragments):
            return "仍包含大写字母"
        return None
    if filter_id == "lowercase_filtered":
        if any(re.search(r"[a-z]", fragment) for fragment in fragments):
            return "仍包含小写字母"
        return None
    return None


__all__ = [
    "FilterScope",
    "DEFAULT_SCOPE",
    "FRAGMENTS",
    "STAGES",
    "FRAGMENT_LABELS",
    "STAGE_LABELS",
    "CONCRETE_FILTER_IDS",
    "StageText",
    "scope_options",
    "get_scope",
    "stage_texts",
    "extract_fragments",
    "concrete_violation",
]
