#!/usr/bin/env python3
"""Top-level launcher used by PyInstaller and source checkouts."""

from __future__ import annotations

from upload_tui.core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
