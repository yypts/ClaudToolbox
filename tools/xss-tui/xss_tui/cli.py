"""Command-line entry point for xss-tui."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .registry import load_registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xss-tui",
        description=(
            "离线 XSS 构造与绕过辅助桌面工具（CustomTkinter GUI）：只做语法变形和解析差异知识速查，"
            "不发送请求、不启动浏览器、不执行脚本。仅限授权测试。"
        ),
    )
    parser.add_argument("--version", action="version", version=f"xss-tui {__version__}")
    parser.add_argument(
        "--project-dir",
        default=None,
        help="项目目录（其下 presets/ 会被加载；默认当前目录）",
    )
    parser.add_argument(
        "--user-dir",
        default=None,
        help="用户预设目录（默认 ~/.xss-tui）",
    )
    parser.add_argument(
        "--context",
        default="html_text",
        help="初始上下文 id（默认 html_text）",
    )
    parser.add_argument(
        "--browser",
        default="chrome",
        help="初始浏览器 id（默认 chrome）",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="打印已加载的上下文/浏览器/技术数量后退出",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="校验预设引用与加载状态后退出（不启动图形界面）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    registry = load_registry(
        project_dir=Path(args.project_dir) if args.project_dir else None,
        user_dir=Path(args.user_dir) if args.user_dir else None,
    )
    if args.context not in registry.contexts:
        parser.error(
            f"未知上下文 {args.context!r}；可选：{', '.join(registry.contexts)}"
        )
    if args.browser not in registry.browsers:
        parser.error(
            f"未知浏览器 {args.browser!r}；可选：{', '.join(registry.browsers)}"
        )
    if args.list:
        print(
            f"xss-tui {__version__}: "
            f"{len(registry.contexts)} contexts, {len(registry.browsers)} browsers, "
            f"{len(registry.transforms)} transforms, {len(registry.events)} events, "
            f"{len(registry.templates)} templates, {len(registry.strategies)} strategies, "
            f"{len(registry.filters)} filters, {len(registry.mxss)} mXSS skeletons"
        )
        if registry.issues:
            for issue in registry.issues:
                print(f"  {issue}", file=sys.stderr)
        return 0
    if args.check:
        if registry.issues:
            print(
                f"xss-tui {__version__}: 预设校验发现 {len(registry.issues)} 条提示",
                file=sys.stderr,
            )
            for issue in registry.issues:
                print(f"  {issue}", file=sys.stderr)
            return 1
        print(
            f"xss-tui {__version__}: 预设校验通过 · "
            f"{len(registry.contexts)} contexts, {len(registry.browsers)} browsers, "
            f"{len(registry.transforms)} transforms, {len(registry.events)} events, "
            f"{len(registry.templates)} templates, {len(registry.strategies)} strategies, "
            f"{len(registry.filters)} filters, {len(registry.mxss)} mXSS skeletons"
        )
        return 0
    from .gui import XssTuiApp

    app = XssTuiApp(
        registry=registry,
        initial_context=args.context,
        initial_browser=args.browser,
    )
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
