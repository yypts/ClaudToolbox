"""Read-only dialect comparison rows for the GUI reference dialog."""

from __future__ import annotations

from .dialects.base import REFERENCE_DIMENSIONS, Dialect
from .dialects.registry import all_dialects

REFERENCE_HEADERS: tuple[str, str, str] = ("维度", "方言", "写法")


def reference_rows(dialect: Dialect) -> list[tuple[str, str, str, bool]]:
    """Return ``(dimension, dialect label, syntax, is_current)`` rows.

    Rows are grouped by reference dimension across every built-in dialect,
    matching the historical 35-row comparison table.
    """

    current = dialect.name
    rows: list[tuple[str, str, str, bool]] = []
    for dimension in REFERENCE_DIMENSIONS:
        for item in all_dialects():
            is_current = item.name == current
            label = item.display_name + ("（当前）" if is_current else "")
            rows.append(
                (
                    dimension.label,
                    label,
                    item.REFERENCE[dimension.key],
                    is_current,
                )
            )
    return rows
