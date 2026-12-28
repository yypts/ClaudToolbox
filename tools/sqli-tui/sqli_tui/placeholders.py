"""Helpers for ``{placeholder}`` fields in function templates."""

from __future__ import annotations

import re
from dataclasses import dataclass

PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass(frozen=True)
class PlaceholderSpan:
    name: str
    start: int
    end: int


@dataclass
class PlaceholderSession:
    """State for Tab-to-next-placeholder navigation after an insertion."""

    region_start: int
    region_end: int
    active_start: int
    active_end: int
    last_text_length: int


def find_placeholders(text: str, start: int = 0, end: int | None = None) -> list[PlaceholderSpan]:
    """Return all placeholder spans within ``text[start:end]``.

    Offsets in the returned spans are absolute offsets in ``text``.
    """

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


def fill_template(template: str, values: dict[str, str]) -> str:
    """Fill known placeholders while leaving unknown ones visible for editing."""

    def replacement(match: re.Match[str]) -> str:
        name = match.group(1)
        return values.get(name, match.group(0))

    return PLACEHOLDER_RE.sub(replacement, template)
