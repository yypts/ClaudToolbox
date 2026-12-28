"""Pure helper functions shared by the CustomTkinter GUI layer.

These helpers contain no Tk calls and can be unit-tested headlessly.  They
convert between character offsets and Tk-style ``"line.column"`` indices,
compute a sensible initial window geometry, and format pane labels.
"""
from __future__ import annotations

SEARCH_DEBOUNCE_MS = 120
COMPLETION_DEBOUNCE_MS = 120

DEFAULT_WIDTH = 1480
DEFAULT_HEIGHT = 900
MIN_WIDTH = 1080
MIN_HEIGHT = 680


def char_offset_from_line_col(text: str, line: int, col: int) -> int:
    """Convert a 1-based line / 0-based column pair to a char offset."""
    if line < 1:
        line = 1
    lines = text.split("\n")
    line = min(line, len(lines))
    prefix = sum(len(item) + 1 for item in lines[: line - 1])
    col = max(0, min(col, len(lines[line - 1])))
    return prefix + col


def line_col_from_char_offset(text: str, offset: int) -> tuple[int, int]:
    """Convert a char offset to a 1-based line / 0-based column pair."""
    offset = max(0, min(offset, len(text)))
    before = text[:offset]
    line = before.count("\n") + 1
    last_newline = before.rfind("\n")
    col = offset if last_newline < 0 else offset - last_newline - 1
    return line, col


def clamp_cursor(offset: int, text_length: int) -> int:
    return max(0, min(int(offset), max(0, int(text_length))))


def window_geometry(screen_width: int, screen_height: int) -> str:
    """Return a centred ``WxH+X+Y`` geometry string that fits the screen."""
    width = min(DEFAULT_WIDTH, max(MIN_WIDTH, int(screen_width * 0.92))) if screen_width > 0 else DEFAULT_WIDTH
    height = min(DEFAULT_HEIGHT, max(MIN_HEIGHT, int(screen_height * 0.9))) if screen_height > 0 else DEFAULT_HEIGHT
    x = max(0, (int(screen_width) - width) // 2) if screen_width > 0 else 40
    y = max(0, (int(screen_height) - height) // 2) if screen_height > 0 else 40
    return f"{width}x{height}+{x}+{y}"


def service_row_label(name: str, port: str, auth: str) -> str:
    return f"{name} · 端口 {port} · 认证 {auth}"


def version_row_label(service_id: str, feature: str, version_range: str) -> str:
    return f"{service_id} · {feature} · {version_range or '—'}"


def button_height_for_label(label: str, line_height: int = 18, padding: int = 14, minimum: int = 32) -> int:
    """Approximate a comfortable button height for multi-line labels."""
    lines = max(1, label.count("\n") + 1)
    return max(minimum, lines * line_height + padding)


def shorten(text: str, limit: int = 60) -> str:
    value = " ".join(str(text).split())
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)].rstrip() + "…"
