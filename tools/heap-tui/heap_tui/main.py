"""Entry point for ``python -m heap_tui`` and the packaged executable."""

from __future__ import annotations


def main() -> None:
    from .gui.app import HeapGuiApp

    HeapGuiApp().mainloop()


if __name__ == "__main__":
    main()
