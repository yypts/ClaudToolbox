"""Placeholder parsing and Tab-to-next state."""

from __future__ import annotations

import re
from dataclasses import dataclass

PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
KNOWN_PLACEHOLDERS = frozenset(
    {
        "TAG",
        "ATTR",
        "EVENT",
        "JSCode",
        "MARKER",
        "HTML",
        "SVG",
        "B64",
        "URL",
        "HOST",
        "PATH",
        "PARAM",
        "CALLBACK",
        "PROTO",
        "PAYLOAD",
        "NONCE",
    }
)


@dataclass(frozen=True)
class PlaceholderSpan:
    name: str
    start: int
    end: int


@dataclass
class PlaceholderSession:
    region_start: int
    region_end: int
    active_start: int
    active_end: int
    last_text_length: int


def find_placeholders(text: str, start: int = 0, end: int | None = None) -> list[PlaceholderSpan]:
    if end is None:
        end = len(text)
    start = max(0, start)
    end = min(len(text), end)
    if start > end:
        return []
    return [
        PlaceholderSpan(match.group(1), match.start(), match.end())
        for match in PLACEHOLDER_RE.finditer(text, start, end)
    ]


def first_placeholder_name(text: str) -> str | None:
    match = PLACEHOLDER_RE.search(text)
    return match.group(1) if match else None


__all__ = [
    "PLACEHOLDER_RE",
    "KNOWN_PLACEHOLDERS",
    "PlaceholderSpan",
    "PlaceholderSession",
    "find_placeholders",
    "first_placeholder_name",
]
