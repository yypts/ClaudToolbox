"""Compatibility shim: the TUI has been replaced by the CustomTkinter GUI."""

from __future__ import annotations

from .gui import Vol3GuiApp, Vol3TuiApp

__all__ = ["Vol3GuiApp", "Vol3TuiApp"]
