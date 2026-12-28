"""Module entry point for ``python -m upload_tui``."""

from __future__ import annotations

from .core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
