"""Quote-aware text helpers shared by transforms.

The helpers work on source text only.  They never import a template engine
or hand anything to an interpreter.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable

MUSTACHE_RE = re.compile(
    r"(?<!\{)\{\{(?!\{)(?P<inner>.*?)(?<!\})\}\}(?!\})", re.DOTALL
)
JINJA_SET_RE = re.compile(r"\{%\s*set\b.*?%\}", re.DOTALL)

_LITERAL_QUOTES = ("'", '"', "`")


@dataclass(frozen=True)
class Literal:
    start: int
    end: int
    quote: str
    content: str


def scan_literals(text: str) -> list[Literal]:
    """Find single, double and backtick quoted regions with backslash escapes."""

    literals: list[Literal] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char not in _LITERAL_QUOTES:
            index += 1
            continue
        quote = char
        start = index
        cursor = index + 1
        escaped = False
        while cursor < length:
            current = text[cursor]
            if escaped:
                escaped = False
            elif current == "\\":
                escaped = True
            elif current == quote:
                literals.append(Literal(start, cursor + 1, quote, text[start + 1 : cursor]))
                index = cursor + 1
                break
            cursor += 1
        else:
            # Unterminated quote: leave the remainder untouched.
            break
    return literals


def _inside_literal(position: int, literals: list[Literal]) -> bool:
    return any(literal.start < position < literal.end for literal in literals)


def rewrite_literals(text: str, repl: Callable[[str, str, int], str | None]) -> str:
    """Replace whole literals while preserving everything else.

    ``repl(content, quote, ordinal)`` returns the full replacement (including
    its own quotes) or ``None`` to keep the original literal.
    """

    parts: list[str] = []
    cursor = 0
    for ordinal, literal in enumerate(scan_literals(text)):
        parts.append(text[cursor : literal.start])
        replacement = repl(literal.content, literal.quote, ordinal)
        if replacement is None:
            parts.append(text[literal.start : literal.end])
        else:
            parts.append(replacement)
        cursor = literal.end
    parts.append(text[cursor:])
    return "".join(parts)


def rewrite_outside_literals(text: str, repl: Callable[[str], str]) -> str:
    """Apply *repl* only to text outside quoted literals."""

    literals = scan_literals(text)
    if not literals:
        return repl(text)
    parts: list[str] = []
    cursor = 0
    for literal in literals:
        parts.append(repl(text[cursor : literal.start]))
        parts.append(text[literal.start : literal.end])
        cursor = literal.end
    parts.append(repl(text[cursor:]))
    return "".join(parts)


def regex_replace_outside(
    text: str,
    pattern: re.Pattern[str],
    repl: Callable[[re.Match[str]], str],
) -> str:
    """Regex-replace matches that begin outside a quoted literal."""

    literals = scan_literals(text)
    parts: list[str] = []
    cursor = 0
    for match in pattern.finditer(text):
        if _inside_literal(match.start(), literals):
            continue
        if match.start() < cursor:
            continue
        parts.append(text[cursor : match.start()])
        parts.append(repl(match))
        cursor = match.end()
    parts.append(text[cursor:])
    return "".join(parts)


def safe_literal_content(content: str, quote: str) -> bool:
    """True when content can be re-quoted without changing its value."""

    return "\\" not in content and quote not in content


def concat_literal_pieces(pieces: list[str], quote: str, op: str = " + ") -> str:
    """Join raw content pieces as a quoted concatenation expression."""

    return op.join(f"{quote}{piece}{quote}" for piece in pieces)


def split_content_at_all(content: str, needle: str) -> list[str] | None:
    """Split content around every underscore, avoiding double underscores.

    Used for keyword/class splitting: every underscore becomes its own piece
    so no piece contains ``__``.  Returns None if *needle* is absent.
    """

    if needle not in content:
        return None
    pieces: list[str] = []
    current: list[str] = []
    for char in content:
        if char == "_":
            if current:
                pieces.append("".join(current))
                current = []
            pieces.append("_")
        else:
            current.append(char)
    if current:
        pieces.append("".join(current))
    return pieces


def split_content_at(content: str, index: int) -> tuple[str, str] | None:
    """Split content at a safe index (not inside a backslash escape)."""

    if index <= 0 or index >= len(content):
        return None
    if content[index - 1] == "\\":
        index += 1
    if index >= len(content):
        return None
    return content[:index], content[index:]


def split_literal_avoiding(content: str, quote: str, needle: str, op: str = " + ") -> str | None:
    """Split one s-quoted literal into concatenated pieces that avoid *needle*."""

    if needle not in content or not safe_literal_content(content, quote):
        return None
    if needle.startswith("__") and needle.endswith("__"):
        pieces = split_content_at_all(content, needle)
        if not pieces:
            return None
        return concat_literal_pieces(pieces, quote, op)
    occurrence = content.find(needle)
    cut = occurrence + max(1, len(needle) // 2)
    split = split_content_at(content, cut)
    if split is None:
        cut = occurrence + len(needle) - 1
        split = split_content_at(content, cut)
    if split is None:
        return None
    first, second = split
    return concat_literal_pieces([first, second], quote, op)


def replace_mustache_expressions(
    text: str, repl: Callable[[str, int], str | None]
) -> str:
    """Rewrite ``{{ expr }}`` (not triple-brace) outside quoted literals."""

    counter = 0

    def substitute(match: re.Match[str]) -> str:
        nonlocal counter
        inner = match.group("inner")
        replacement = repl(inner, counter)
        if replacement is None:
            return f"{{{{ {inner.strip()} }}}}"
        counter += 1
        return replacement

    return regex_replace_outside(text, MUSTACHE_RE, substitute)


def arithmetic_inner(inner: str) -> bool:
    stripped = inner.strip()
    if not stripped or not re.fullmatch(r"[0-9\s+\-*/%().]+", stripped):
        return False
    return any(char.isdigit() for char in stripped)


def all_chars_are_ascii_literals(content: str) -> bool:
    return all(ord(char) < 256 for char in content)


def encode_limited_chars(text: str, chars: set[str], encoder: Callable[[int], str]) -> str:
    """Encode selected characters outside literals with *encoder(ordinal)*."""

    return rewrite_outside_literals(
        text,
        lambda chunk: "".join(encoder(ord(ch)) if ch in chars else ch for ch in chunk),
    )


def encode_literal_chars(text: str, encoder: Callable[[int], str], *, only_chars: set[str] | None = None) -> str:
    """Encode characters inside string literals while keeping outer quotes."""

    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if only_chars is not None and not any(ch in only_chars for ch in content):
            return None
        encoded: list[str] = []
        for char in content:
            if only_chars is None or char in only_chars:
                encoded.append(encoder(ord(char)))
            else:
                encoded.append(char)
        if "".join(encoded) == content:
            return None
        return f"{quote}{''.join(encoded)}{quote}"

    return rewrite_literals(text, repl)


def encode_content(content: str, encoder: Callable[[int], str]) -> str:
    return "".join(encoder(ord(char)) for char in content)


__all__ = [
    "JINJA_SET_RE",
    "MUSTACHE_RE",
    "Literal",
    "all_chars_are_ascii_literals",
    "arithmetic_inner",
    "concat_literal_pieces",
    "encode_content",
    "encode_limited_chars",
    "encode_literal_chars",
    "regex_replace_outside",
    "replace_mustache_expressions",
    "rewrite_literals",
    "rewrite_outside_literals",
    "safe_literal_content",
    "scan_literals",
    "split_content_at",
    "split_content_at_all",
    "split_literal_avoiding",
]
