"""Command-line entry point for ssti-tui."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from . import __version__
from .registry import load_registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssti-tui",
        description="离线、上下文感知的 SSTI 模板表达式变形辅助桌面 GUI（CustomTkinter，仅限授权测试）",
    )
    parser.add_argument(
        "--engine", "-e",
        default="jinja2",
        metavar="NAME",
        help="初始引擎 id 或名称（默认 jinja2；例如 twig、freemarker、Spring EL）",
    )
    parser.add_argument(
        "--context", "-c",
        default="raw",
        metavar="NAME",
        help="初始上下文 id 或名称（默认 raw；例如 html、json、url_param）",
    )
    parser.add_argument(
        "--project-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="项目目录；读取其中的 presets/（默认当前目录）",
    )
    parser.add_argument(
        "--user-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="用户配置目录（默认 ~/.ssti-tui）",
    )
    parser.add_argument(
        "--list-engines",
        action="store_true",
        help="列出全部内置引擎后退出",
    )
    parser.add_argument(
        "--list-presets",
        action="store_true",
        help="列出预设数量与加载警告后退出",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"ssti-tui {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    registry = load_registry(project_dir=args.project_dir, user_dir=args.user_dir)

    if args.list_engines:
        for engine in registry.ordered_engines():
            print(f"{engine.id:12} {engine.name:20} {engine.language:12} {engine.syntax_label()}")
        return 0
    if args.list_presets:
        print(
            f"engines={len(registry.engines)} transforms={len(registry.transforms)} "
            f"templates={len(registry.templates)} chains={len(registry.chains)} "
            f"strategies={len(registry.strategies)} assumptions={len(registry.assumptions)}"
        )
        for warning in registry.load_warnings:
            print("WARNING:", warning)
        return 0

    engine_id = registry.resolve_engine(args.engine)
    if engine_id is None:
        parser.error(
            f"unknown engine {args.engine!r}; available: " + ", ".join(registry.engine_order)
        )
    context_id = registry.resolve_context(args.context)
    if context_id is None:
        parser.error(
            f"unknown context {args.context!r}; available: " + ", ".join(registry.context_order)
        )
    for warning in registry.load_warnings:
        print(f"ssti-tui: preset warning: {warning}", file=sys.stderr)

    # Imported lazily so headless CLI flags (--list-*, --version) never need Tk.
    from .app import SstiApp

    app = SstiApp(
        registry=registry,
        initial_engine=engine_id,
        initial_context=context_id,
    )
    app.mainloop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
