"""Application module.

The desktop GUI lives in :mod:`sqli_tui.gui`.  This module re-exports the
CustomTkinter application class so existing imports
(``from sqli_tui.app import ...``) keep working without creating a Tk root at
import time.
"""

from __future__ import annotations

from .gui import SqliGuiApp, run_gui

# Backwards-compatible alias for older callers/tests.
SqliTuiApp = SqliGuiApp

__all__ = ["SqliGuiApp", "SqliTuiApp", "run_gui"]
