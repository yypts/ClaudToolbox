"""Small helpers shared by the CustomTkinter GUI modules."""

from __future__ import annotations

from typing import Any


def copy_to_clipboard(widget: Any, text: str) -> bool:
    """Copy *text* via Tk clipboard with graceful fallback on failure."""

    targets: list[Any] = [widget]
    try:
        top = widget.winfo_toplevel()
        if top is not None and top is not widget:
            targets.append(top)
    except Exception:
        pass
    for target in targets:
        if target is None:
            continue
        try:
            target.clipboard_clear()
            target.clipboard_append(text)
            try:
                target.update_idletasks()
            except Exception:
                pass
            return True
        except Exception:
            continue
    return False


def estimate_label_height(
    text: str,
    wraplength: int,
    *,
    line_height: int = 17,
    min_height: int = 24,
    padding: int = 8,
) -> int:
    """Rough label height estimate so wrapped CTkLabel text is not clipped."""

    if text is None:
        return min_height
    value = str(text)
    if not value:
        return min_height
    width = max(40, int(wraplength or 240))
    lines = 0
    for raw_line in value.split("\n"):
        units = sum(12 if ord(char) > 0x2E80 else 7 for char in raw_line)
        lines += max(1, (units + width - 1) // width)
    return max(min_height, lines * line_height + padding)


def set_readonly_text(textbox: Any, text: str) -> None:
    """Replace a disabled CTkTextbox content, preserving scroll position."""

    yview = None
    try:
        yview = textbox._textbox.yview()[0]
    except Exception:
        pass
    try:
        textbox.configure(state="normal")
        textbox.delete("1.0", "end")
        textbox.insert("1.0", text)
    finally:
        try:
            textbox.configure(state="disabled")
        except Exception:
            pass
    if yview is not None:
        try:
            textbox._textbox.yview_moveto(yview)
        except Exception:
            pass


__all__ = ["copy_to_clipboard", "estimate_label_height", "set_readonly_text"]
