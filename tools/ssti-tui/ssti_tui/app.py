"""Compatibility shim: the Textual/CustomTkinter UI was replaced by the Qt 6 GUI."""

from __future__ import annotations

from .gui_qt import SstiGuiApp

SstiApp = SstiGuiApp

__all__ = ["SstiApp", "SstiGuiApp"]
