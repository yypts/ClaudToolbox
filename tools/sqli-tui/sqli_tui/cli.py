"""Command-line entry point for sqli-tui."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from . import __version__
from .constants import DIALECT_ORDER, resolve_dialect_name
from .gui_controller import SqliController


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sqli-tui",
        description="离线、上下文感知的 SQL 注入手注输入加速器（CustomTkinter GUI）",
    )
    parser.add_argument(
        "--dialect",
        default="mysql",
        metavar="NAME",
        help="初始方言：mysql / mssql / postgresql / oracle / sqlite（默认 mysql）",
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
        help="用户配置目录（默认 ~/.sqli-tui）",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="仅加载并校验预设与方言配置，打印摘要后退出（不打开图形界面）",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"sqli-tui {__version__}",
    )
    return parser


def _run_check(args: argparse.Namespace) -> int:
    controller = SqliController(
        initial_dialect=args.dialect,
        project_dir=args.project_dir,
        user_dir=args.user_dir,
    )
    dialect = controller.dialect
    repository = controller.repository
    print(f"sqli-tui {__version__} check ok")
    print(f"dialect: {dialect.name} ({dialect.display_name})")
    print(f"functions: {len(dialect.functions())}")
    print(f"injection groups: {len(dialect.injection_groups())}")
    print(f"metadata queries: {len(dialect.metadata_queries())}")
    print(f"waf profiles: {len(controller.waf_profiles())}")
    print(f"preset files: {len(repository.loaded_files)}")
    print(f"preset issues: {len(repository.issues)}")
    for issue in repository.issues:
        print(f"  warning: {issue}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if resolve_dialect_name(args.dialect) is None:
        parser.error(
            f"unknown dialect {args.dialect!r}; expected one of "
            f"{', '.join(DIALECT_ORDER)}"
        )
    if args.check:
        return _run_check(args)

    import tkinter as tk

    from .gui import SqliGuiApp

    try:
        app = SqliGuiApp(
            initial_dialect=args.dialect,
            project_dir=args.project_dir,
            user_dir=args.user_dir,
        )
    except tk.TclError as error:
        print(
            "sqli-tui: 无法启动图形界面（没有可用的图形显示？）："
            f"{error}\n"
            "提示：可使用 `sqli-tui --check` 在无显示环境下校验预设。",
            file=sys.stderr,
        )
        return 1
    app.mainloop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
