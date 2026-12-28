"""Convenience entry: ``python -m upload_tui`` or ``python upload_tui/main.py``."""

from __future__ import annotations

from .core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
