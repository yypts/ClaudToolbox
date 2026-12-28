"""CLI entry point for audit-tui."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .core.config import Config
from .gui import AuditGuiApp


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audit-tui",
        description=(
            "Offline CustomTkinter static code audit workbench: scans a project, "
            "builds a function-level call graph, and visualises suspicious "
            "paths from entry points to dangerous sinks. Target code is never "
            "executed and no network requests are sent. Authorised audits only."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="project directory to open (can also be opened later with /open in the UI)",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--mode",
        choices=("auto", "treesitter", "fallback"),
        help="force parse mode (default: config, usually auto)",
    )
    group.add_argument(
        "--fallback",
        action="store_true",
        help="force the pure-Python fallback parser (lower accuracy, zero native dependency)",
    )
    parser.add_argument(
        "--config",
        metavar="YAML",
        help="path to config.yaml (default: ~/.audit-tui/config.yaml)",
    )
    parser.add_argument("--version", action="version", version=f"audit-tui {__version__}")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = Config.load(args.config)
    mode: str | None
    if args.fallback:
        mode = "fallback"
    elif args.mode:
        mode = args.mode
    else:
        mode = None
    app = AuditGuiApp(project_path=args.path, config=config, mode=mode)
    try:
        app.mainloop()
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":  # pragma: no cover
    main()
