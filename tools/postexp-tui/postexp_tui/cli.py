"""Command-line entry point for postexp-tui."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config_loader import load_registry
from .constants import APP_NAME, APP_TAGLINE, APP_VERSION, ECHO_MODE_ORDER, STAGES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=(
            "授权测试用后渗透命令骨架构造器与中间件知识速查层。"
            "完全离线运行，不连接目标、不发送请求、不执行命令。"
        ),
        epilog="仅限已获明确授权的安全测试、教学与实验环境。",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    parser.add_argument(
        "--service", default="redis",
        help="初始服务 id（默认 redis；用 --list-services 查看全部）",
    )
    parser.add_argument(
        "--stage", default=None, choices=list(STAGES),
        help="初始阶段：probe/command/write/replication/persistence/echo/privesc/lateral；缺省按服务选择",
    )
    parser.add_argument(
        "--echo", default="direct", choices=list(ECHO_MODE_ORDER),
        help="初始回显方式（默认 direct）",
    )
    parser.add_argument(
        "--project-dir", default=None,
        help="项目目录（读取其中的 presets/；也接受直接传入 presets 目录）",
    )
    parser.add_argument(
        "--user-dir", default=None,
        help="用户预设目录（默认 ~/.postexp-tui）",
    )
    parser.add_argument("--list-services", action="store_true", help="列出内置/叠加后的服务并退出")
    parser.add_argument("--list-vectors", metavar="SERVICE", default=None, help="列出某服务的向量 id、阶段与骨架并退出")
    parser.add_argument("--list-templates", action="store_true", help="列出模板 id 与服务/阶段并退出")
    parser.add_argument("--list-strategies", action="store_true", help="列出策略 id 与步骤并退出")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    registry = load_registry(project_dir=args.project_dir, user_dir=args.user_dir)
    for warning in registry.load_warnings:
        print(f"preset warning: {warning}", file=sys.stderr)

    if args.list_services:
        print("id\tname\tport\tauth\tvectors")
        for service in registry.services.values():
            print(
                f"{service.id}\t{service.name}\t{service.display_port()}\t"
                f"{'/'.join(service.auth_modes)}\t{len(registry.vectors_for(service.id))}"
            )
        return 0

    if args.list_vectors:
        service_id = args.list_vectors
        if service_id not in registry.services:
            parser.error(f"未知服务：{service_id}")
        for vector in registry.vectors_for(service_id):
            marker = " [knowledge]" if vector.note_only else ""
            print(f"{vector.id}\t{vector.stage}\t{vector.name}{marker}\t{vector.skeleton.splitlines()[0] if vector.skeleton else ''}")
        return 0

    if args.list_templates:
        for preset in registry.templates.values():
            print(f"{preset.id}\t{preset.service_scope}\t{preset.stage}\t{preset.name}")
        return 0

    if args.list_strategies:
        for strategy in registry.strategies.values():
            print(f"{strategy.id}\t{strategy.service_scope}\t{' -> '.join(strategy.steps)}")
        return 0

    if args.service not in registry.services:
        parser.error(
            f"未知服务 {args.service!r}；可选：{', '.join(registry.service_ids())}"
        )

    # Import the GUI lazily so --list-* / --help work without a display.
    from .app import PostExpApp

    app = PostExpApp(
        registry=registry,
        initial_service=args.service,
        initial_stage=args.stage,
        initial_echo=args.echo,
    )
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
