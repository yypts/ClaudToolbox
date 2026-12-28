"""UI-independent placeholder utilities for the expression editor.

The GUI uses a CustomTkinter ``CTkTextbox``; the pure placeholder
parsing/navigation helpers live here so both the GUI and headless tests share
them.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable

PLACEHOLDER_RE = re.compile(r"\{([A-Z][A-Z0-9_]*)\}")

Location = tuple[int, int]


@dataclass(frozen=True)
class Placeholder:
    name: str
    outer_start: int
    outer_end: int
    inner_start: int
    inner_end: int


def offset_to_location(text: str, offset: int) -> Location:
    """Convert a character offset to a zero-based ``(row, column)`` pair."""

    offset = max(0, min(offset, len(text)))
    row = text.count("\n", 0, offset)
    last_newline = text.rfind("\n", 0, offset)
    column = offset if last_newline < 0 else offset - last_newline - 1
    return (row, column)


def location_to_offset(text: str, location: Location) -> int:
    """Convert a zero-based ``(row, column)`` pair to a character offset."""

    row, column = location
    if row < 0:
        return 0
    lines = text.split("\n")
    if row >= len(lines):
        return len(text)
    offset = sum(len(line) + 1 for line in lines[:row]) + max(0, min(column, len(lines[row])))
    return max(0, min(offset, len(text)))


def find_placeholders(text: str, ordered_names: Iterable[str] = ()) -> list[Placeholder]:
    """Find ``{NAME}`` placeholders, optionally in a declared Tab order."""

    names = tuple(ordered_names)
    result: list[Placeholder] = []
    if names:
        for name in names:
            token = "{" + name + "}"
            start = 0
            while True:
                index = text.find(token, start)
                if index < 0:
                    break
                result.append(
                    Placeholder(
                        name,
                        index,
                        index + len(token),
                        index + 1,
                        index + len(token) - 1,
                    )
                )
                start = index + len(token)
        return result
    for match in PLACEHOLDER_RE.finditer(text):
        result.append(
            Placeholder(
                match.group(1),
                match.start(),
                match.end(),
                match.start() + 1,
                match.end() - 1,
            )
        )
    return result


def select_placeholder_by_name(text: str, name: str) -> tuple[int, int] | None:
    """Return the inner selection range of the first ``{name}`` placeholder."""

    target = "{" + name + "}"
    index = text.find(target)
    if index < 0:
        return None
    return index + 1, index + len(target) - 1


def insert_skeleton_text(
    text: str,
    selection_start: int,
    selection_end: int,
    skeleton: str,
    placeholder_names: Iterable[str] = (),
    *,
    replace: bool = False,
) -> tuple[str, int, int, tuple[str, ...]]:
    """Insert/replace *skeleton* and select the first inserted placeholder.

    Returns ``(new_text, sel_start, sel_end, placeholder_order)``.  When
    *replace* is true the whole document is replaced; otherwise the given
    selection (or insertion point when start == end) is replaced, preserving
    any existing text outside it.
    """

    names = tuple(placeholder_names)
    length = len(text)
    sel_start = max(0, min(selection_start, length))
    sel_end = max(0, min(selection_end, length))
    if sel_end < sel_start:
        sel_start, sel_end = sel_end, sel_start

    if replace:
        start_offset = 0
        new_text = skeleton
    else:
        start_offset = sel_start
        new_text = text[:sel_start] + skeleton + text[sel_end:]

    placeholders = find_placeholders(new_text, names) if names else find_placeholders(new_text)
    inserted_end = start_offset + len(skeleton)
    in_region = [item for item in placeholders if start_offset <= item.outer_start < inserted_end]
    target = in_region[0] if in_region else None
    if target is not None:
        out_start, out_end = target.inner_start, target.inner_end
    else:
        end = min(inserted_end, len(new_text))
        out_start, out_end = end, end
    return new_text, out_start, out_end, names


def navigate_placeholder(
    text: str,
    cursor_offset: int,
    ordered_names: Iterable[str],
    direction: int,
) -> tuple[int, int] | None:
    """Return the next/previous placeholder inner selection range, if any."""

    placeholders = find_placeholders(text, tuple(ordered_names))
    if not placeholders:
        return None
    cursor = max(0, min(cursor_offset, len(text)))
    current: int | None = None
    for index, placeholder in enumerate(placeholders):
        if placeholder.outer_start <= cursor < placeholder.outer_end:
            current = index
            break
    if current is None:
        if direction > 0:
            candidates = [i for i, item in enumerate(placeholders) if item.inner_start >= cursor]
            current = candidates[0] if candidates else 0
        else:
            candidates = [i for i, item in enumerate(placeholders) if item.inner_end <= cursor]
            current = candidates[-1] if candidates else len(placeholders) - 1
        target = placeholders[current]
        return target.inner_start, target.inner_end
    target = placeholders[(current + direction) % len(placeholders)]
    return target.inner_start, target.inner_end


__all__ = [
    "Location",
    "PLACEHOLDER_RE",
    "Placeholder",
    "find_placeholders",
    "insert_skeleton_text",
    "location_to_offset",
    "navigate_placeholder",
    "offset_to_location",
    "select_placeholder_by_name",
]
