"""Command-line entry point for upload-tui."""

from __future__ import annotations

import argparse
import sys

from .. import __version__
from .registry import Registry
from .selfcheck import run_self_check


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="upload-tui",
        description=(
            "Offline CustomTkinter GUI workbench for manually shaping upload payload "
            "skeletons (authorized testing only). It makes no network calls "
            "and executes no generated content. Only an explicit export dialog "
            "writes a user-chosen UTF-8 text file."
        ),
    )
    parser.add_argument("--project-dir", default=None, help="directory containing optional presets/ overlays")
    parser.add_argument("--user-dir", default=None, help="user preset directory (default: ~/.upload-tui)")
    parser.add_argument("--parser", default="php", help="initial target parser id (php/apache/nginx/iis/php_fpm/generic)")
    parser.add_argument("--language", default="php", help="initial target language (php/jsp/asp/aspx/perl/python)")
    parser.add_argument("--context", default="multipart", help="initial target context (multipart/base64/json/raw)")
    parser.add_argument("--no-layers", action="store_true", help="only load built-in presets (ignore project/user YAML)")
    parser.add_argument("--check", action="store_true", help="run headless core checks and exit")
    parser.add_argument("--list-transforms", action="store_true", help="print registry summary and exit")
    parser.add_argument("--version", action="version", version=f"upload-tui {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    registry = Registry(
        project_dir=args.project_dir,
        user_dir=args.user_dir,
        load_layers=not args.no_layers,
    )
    if args.check:
        results = run_self_check(registry)
        failures = [result for result in results if not result.passed]
        for result in results:
            marker = "PASS" if result.passed else "FAIL"
            suffix = f" — {result.detail}" if result.detail else ""
            print(f"[{marker}] {result.name}{suffix}")
        print(
            f"\n{len(results) - len(failures)}/{len(results)} checks passed; "
            f"{len(registry.transforms)} transforms, {len(registry.templates)} templates, "
            f"{len(registry.assumptions)} assumptions, {len(registry.strategies)} strategies."
        )
        for warning in registry.warnings:
            print(f"[warn] {warning}")
        return 1 if failures else 0
    if args.list_transforms:
        print(f"upload-tui registry: {len(registry.transforms)} transforms")
        for category, label, transforms in registry.grouped_transforms():
            print(f"\n{label} ({len(transforms)})")
            for transform in transforms:
                print(f"  {transform.id:34s} {transform.name}")
        print(
            f"\nTemplates: {len(registry.templates)} | Assumptions: {len(registry.assumptions)} | "
            f"Strategies: {len(registry.strategies)} | Parser notes: {len(registry.notes_for([], 'php'))}"
        )
        for warning in registry.warnings:
            print(f"[warn] {warning}")
        return 0

    # Import the GUI lazily so --check/--list-transforms also work without a display.
    from ..gui.app import UploadGuiApp

    app = UploadGuiApp(
        registry=registry,
        initial_parser=args.parser,
        initial_language=args.language,
        initial_context=args.context,
    )
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
