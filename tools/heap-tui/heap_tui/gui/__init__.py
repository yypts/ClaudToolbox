"""CustomTkinter desktop GUI package for heap-tui."""

from __future__ import annotations

__all__ = ["HeapGuiApp"]


def __getattr__(name: str):
    if name == "HeapGuiApp":
        from .app import HeapGuiApp

        return HeapGuiApp
    raise AttributeError(name)
