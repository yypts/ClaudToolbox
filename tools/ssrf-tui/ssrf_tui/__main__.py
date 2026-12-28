"""Command-line entry point for ssrf-tui."""

from __future__ import annotations

import argparse
from pathlib import Path

from . import __version__
from .registry import Registry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssrf-tui",
        description=(
            "离线 SSRF 构造与绕过辅助桌面工具。仅生成 URL 字符串与知识提示，"
            "不发送请求、不做 DNS 解析、不扫描端口。仅限授权测试。"
        ),
    )
    parser.add_argument(
        "--custom",
        type=Path,
        default=None,
        metavar="PATH",
        help="自定义 transforms.yaml 路径（默认 ~/.ssrf-tui/transforms.yaml）",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="打印注册表统计后退出，不启动图形界面",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    registry = Registry(custom_path=args.custom)
    if args.check:
        print(f"ssrf-tui {__version__}")
        print(f"transforms: {len(registry.transforms)}")
        print(f"assumptions: {len(registry.assumptions)}")
        print(f"strategies: {len(registry.strategies)}")
        print(f"templates: {len(registry.templates)}")
        print(f"custom transforms: {len(registry.loaded_custom_ids)}")
        for warning in registry.warnings:
            print(f"warning: {warning}")
        return 0
    # Imported lazily so --check / --version work without a display or even
    # when tkinter is unavailable.
    from .gui import SsrfGuiApp

    app = SsrfGuiApp(registry=registry)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
