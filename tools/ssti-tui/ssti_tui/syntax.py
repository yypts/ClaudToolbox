"""Detection and syntax-skeleton conversion helpers.

These helpers never evaluate expressions.  They only recognise delimiter
families and re-wrap the inner text for another engine, leaving the inner
expression syntax untouched for the operator to review.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:  # pragma: no cover
    from .engines.base import TemplateEngine


@dataclass(frozen=True)
class SyntaxPattern:
    id: str
    label: str
    regex: re.Pattern[str]
    family: str


_ORDERED_PATTERNS: tuple[tuple[str, str, str, str], ...] = (
    (
        "thymeleaf_inline",
        "[[${...}]] 内联表达式",
        r"\[\[\$\{(?P<expr>.*?)\}\]\]",
        "thymeleaf",
    ),
    (
        "thymeleaf_preprocess",
        "__${...}__ 预处理表达式",
        r"__\$\{(?P<expr>.*?)\}__",
        "thymeleaf",
    ),
    (
        "erb",
        "<%= ... %> 输出标签",
        r"<%=\s*(?P<expr>.*?)\s*%>",
        "erb",
    ),
    (
        "dollar",
        "${...} 表达式",
        r"\$\{(?P<expr>.*?)\}",
        "dollar",
    ),
    (
        "jinja_stmt",
        "{% ... %} 模板语句",
        r"\{%\s*(?P<expr>.*?)\s*%\}",
        "jinja",
    ),
    (
        "mustache",
        "{{...}} 表达式",
        r"\{\{(?P<expr>.*?)\}\}",
        "mustache",
    ),
    (
        "hash_brace",
        "#{...} 插值",
        r"#\{(?P<expr>.*?)\}",
        "hash_brace",
    ),
    (
        "ognl",
        "%{...} OGNL 表达式",
        r"%\{\s*(?P<expr>.*?)\s*\}",
        "ognl",
    ),
    (
        "razor",
        "@(...) Razor 表达式",
        r"@\((?P<expr>.*?)\)",
        "razor",
    ),
    (
        "smarty",
        "{...} 单花括号表达式",
        r"(?<![\$%\{#@*])\{(?!\{)(?P<expr>[^{}\"'':\n]+)\}(?!\})",
        "smarty",
    ),
)

SYNTAX_PATTERNS: tuple[SyntaxPattern, ...] = tuple(
    SyntaxPattern(pattern_id, label, re.compile(regex, re.DOTALL), family)
    for pattern_id, label, regex, family in _ORDERED_PATTERNS
)
_BY_ID = {pattern.id: pattern for pattern in SYNTAX_PATTERNS}


@dataclass(frozen=True)
class DetectedSyntax:
    pattern: SyntaxPattern
    start: int
    end: int
    inner: str


def scope_matches(scope: Iterable[str], engine: "TemplateEngine") -> bool:
    """Whether *engine* satisfies a scope token list (``*``, id or family)."""

    tokens = tuple(scope)
    if not tokens or "*" in tokens:
        return True
    return engine.id in tokens or engine.family in tokens


def context_scope_matches(scope: Iterable[str], context_id: str) -> bool:
    tokens = tuple(scope)
    return not tokens or "*" in tokens or context_id in tokens


def engine_supports(engine: "TemplateEngine", pattern_id: str) -> bool:
    return pattern_id in engine.supported_syntaxes


def scan_syntax(text: str) -> list[DetectedSyntax]:
    """Return non-overlapping, outermost syntax matches ordered by position."""

    candidates: list[tuple[int, int, SyntaxPattern, str]] = []
    for pattern in SYNTAX_PATTERNS:
        for match in pattern.regex.finditer(text):
            candidates.append((match.start(), match.end(), pattern, match.group("expr")))
    # Prefer longer / earlier outer matches, then skip anything overlapping.
    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[tuple[int, int, SyntaxPattern, str]] = []
    occupied_until = -1
    for start, end, pattern, inner in candidates:
        if start < occupied_until:
            continue
        selected.append((start, end, pattern, inner))
        occupied_until = end
    return [DetectedSyntax(pattern, start, end, inner) for start, end, pattern, inner in selected]


def detect_unsupported(text: str, engine: "TemplateEngine") -> list[DetectedSyntax]:
    return [item for item in scan_syntax(text) if not engine_supports(engine, item.pattern.id)]


def wrap_engine_expression(engine: "TemplateEngine", inner: str) -> str:
    inner = inner.strip()
    return engine.wrap_expression(inner)


def convert_unsupported(text: str, engine: "TemplateEngine") -> tuple[str, list[tuple[str, str]]]:
    """Rewrite unsupported delimiter families to *engine*'s common wrapper.

    Only the outermost *unsupported* delimiters are replaced.  If the engine
    already supports a construct it is left untouched.  The return value is
    ``(new_text, changes)`` where changes are ``(old_fragment, new_fragment)``.
    """

    detected = detect_unsupported(text, engine)
    if not detected:
        return text, []
    parts: list[str] = []
    changes: list[tuple[str, str]] = []
    cursor = 0
    for item in detected:
        parts.append(text[cursor : item.start])
        replacement = wrap_engine_expression(engine, item.inner)
        old = text[item.start : item.end]
        if replacement != old:
            parts.append(replacement)
            changes.append((old, replacement))
        else:
            parts.append(old)
        cursor = item.end
    parts.append(text[cursor:])
    return "".join(parts), changes


def engine_common_syntax(engine: "TemplateEngine") -> str:
    """Human-readable common syntax label such as ``{{...}}`` or ``${...}``."""

    return engine.syntax_label()


def describe_equivalence(engine: "TemplateEngine", changes: list[tuple[str, str]]) -> str:
    if not changes:
        return "当前输入已经使用当前引擎支持的语法骨架。"
    old, new = changes[0]
    return f"可将 {old} 改为 {new}（仅替换分隔符，内部表达式由你复核）。"


__all__ = [
    "DetectedSyntax",
    "SYNTAX_PATTERNS",
    "convert_unsupported",
    "detect_unsupported",
    "engine_common_syntax",
    "describe_equivalence",
    "scan_syntax",
    "scope_matches",
    "context_scope_matches",
    "wrap_engine_expression",
]
