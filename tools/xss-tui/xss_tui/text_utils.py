"""Text/offset helpers shared by editor, templates and autocomplete."""

from __future__ import annotations


def clamp_offset(text: str, offset: int) -> int:
    return max(0, min(offset, len(text)))


def location_to_offset(text: str, row: int, column: int) -> int:
    lines = text.split("\n")
    if row < 0:
        return 0
    if row >= len(lines):
        return len(text)
    prefix = sum(len(line) + 1 for line in lines[:row])
    return min(len(text), prefix + max(0, column))


def offset_to_location(text: str, offset: int) -> tuple[int, int]:
    offset = clamp_offset(text, offset)
    row = text.count("\n", 0, offset)
    line_start = text.rfind("\n", 0, offset) + 1
    return row, offset - line_start


def first_difference(old: str, new: str) -> int:
    limit = min(len(old), len(new))
    for index in range(limit):
        if old[index] != new[index]:
            return index
    return limit
