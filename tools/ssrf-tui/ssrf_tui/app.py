"""Application entry class for the CustomTkinter GUI."""

from __future__ import annotations

from .controller import DEFAULT_BASE
from .gui import SsrfGuiApp, SsrfTuiApp

__all__ = ["DEFAULT_BASE", "SsrfGuiApp", "SsrfTuiApp"]
