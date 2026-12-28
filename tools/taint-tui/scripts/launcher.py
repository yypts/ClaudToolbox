"""PyInstaller frozen-entry launcher (keeps package-relative imports intact)."""
from taint_tui.main import main

if __name__ == "__main__":
    raise SystemExit(main())
