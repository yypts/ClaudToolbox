"""Small text helpers (no I/O, no execution)."""

from __future__ import annotations

import re
from typing import Iterable

_PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}|__[A-Z][A-Z0-9_]*__")
_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\([rnt0\\])")


def escape_bytes(data: bytes) -> str:
    """Render bytes as an unambiguous ASCII skeleton (``\\xNN`` escapes)."""
    out: list[str] = []
    for byte in data:
        if 32 <= byte <= 126 and byte != 92:
            out.append(chr(byte))
        elif byte == 10:
            out.append("\\n")
        elif byte == 13:
            out.append("\\r")
        elif byte == 9:
            out.append("\\t")
        elif byte == 92:
            out.append("\\\\")
        else:
            out.append(f"\\x{byte:02X}")
    return "".join(out)


def parse_escaped_bytes(value: str) -> bytes:
    """Parse ``GIF89a`` or ``\\x89PNG\\r\\n\\x1a\\n`` without executing anything."""
    result = bytearray()
    escapes = {"r": 13, "n": 10, "t": 9, "0": 0, "\\": 92}
    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char == "\\" and index + 1 < length:
            nxt = value[index + 1]
            if nxt == "x" and index + 3 < length:
                pair = value[index + 2 : index + 4]
                if all(digit in "0123456789abcdefABCDEF" for digit in pair):
                    result.append(int(pair, 16))
                    index += 4
                    continue
            if nxt in escapes:
                result.append(escapes[nxt])
                index += 2
                continue
        result.extend(char.encode("utf-8", errors="surrogateescape"))
        index += 1
    return bytes(result)


def placeholder_matches(text: str) -> list[re.Match[str]]:
    return list(_PLACEHOLDER_RE.finditer(text))


def has_placeholders(text: str) -> bool:
    return bool(_PLACEHOLDER_RE.search(text))


def append_notes(current: str, addition: str) -> str:
    addition = addition.strip()
    if not addition:
        return current
    current = current.strip()
    if not current:
        return addition
    if addition in current:
        return current
    return f"{current} · {addition}"


def unique_join(values: Iterable[str], separator: str = " · ") -> str:
    seen: list[str] = []
    for value in values:
        cleaned = value.strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    return separator.join(seen)


def basename(filename: str) -> str:
    """Return the final path component for both slash styles (no disk access)."""
    normalized = filename.replace("\\", "/")
    return normalized.rsplit("/", 1)[-1]


def split_extension(filename: str) -> tuple[str, str]:
    """Split ``shell.php`` into ``('shell', 'php')``; drive letters are kept."""
    base = basename(filename)
    if "." not in base or base.endswith("."):
        return base, ""
    stem, ext = base.rsplit(".", 1)
    return stem, ext


def replace_extension(filename: str, new_extension: str) -> str:
    """Replace the final extension, preserving a simple directory prefix."""
    normalized = filename.replace("\\", "/")
    directory, slash, base = normalized.rpartition("/")
    stem, _old = split_extension(base)
    new_base = f"{stem}.{new_extension}" if new_extension else stem
    return f"{directory}{slash}{new_base}"


def normalized_parser(value: str) -> str:
    value = (value or "").strip().lower().replace("-", "_")
    if value in {"php", "php5", "php7", "php8"}:
        return "php"
    if value in {"phpfpm", "fpm"}:
        return "php_fpm"
    if value in {"iis", "iis7", "iis8"}:
        return "iis"
    if value in {"apache", "httpd"}:
        return "apache"
    if value in {"nginx", "openresty"}:
        return "nginx"
    return "generic"
