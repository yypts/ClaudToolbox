"""Application entry point for bash-evasiv-tui (CustomTkinter GUI)."""

from __future__ import annotations

from .gui import BashEvasivGuiApp as BashEvasivApp
from .gui import QuickRefDialog, main

__all__ = ["BashEvasivApp", "BashEvasivGuiApp", "QuickRefDialog", "main"]

if __name__ == "__main__":
    main()
