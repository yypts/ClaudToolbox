"""Console entry point for deser-tui."""

from __future__ import annotations

import argparse
import sys


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deser-tui",
        description="Offline CustomTkinter workbench for manually constructing serialization payloads (authorised testing only).",
    )
    parser.add_argument("--version", action="store_true", help="print version and exit")
    parser.add_argument(
        "--check",
        action="store_true",
        help="load templates/knowledge and verify the installation, then exit (does not open the GUI)",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    from deser_tui import __version__

    args = _build_parser().parse_args(argv)
    if args.version:
        print(f"deser-tui {__version__}")
        return
    if args.check:
        from deser_tui.core.knowledge import KnowledgeBase
        from deser_tui.core.templates import TemplateStore

        store = TemplateStore()
        kb = KnowledgeBase()
        if store.errors:
            print("template errors:")
            print("\n".join(store.errors))
            sys.exit(1)
        if kb.errors:
            print("knowledge errors:")
            print("\n".join(kb.errors))
            sys.exit(1)
        counts = {fmt: len(store.by_format(fmt)) for fmt in ("php", "java", "pickle", "ruby", "dotnet", "yaml")}
        print(f"deser-tui {__version__}: OK")
        print("templates: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
        print("known formats: " + ", ".join(kb.filters.keys()))
        return

    from deser_tui.gui import DeserGuiApp

    DeserGuiApp().mainloop()


if __name__ == "__main__":
    main()
