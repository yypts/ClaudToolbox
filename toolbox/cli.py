"""Entry point for ClaudToolbox."""

from __future__ import annotations

import argparse
import sys


def _icon_path() -> str | None:
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    candidates = [
        root / "icon" / "hicolor" / "256x256" / "apps" / "org.claudtool.ClaudToolbox.png",
        root / "icon" / "claud-toolbox.svg",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="claud-toolbox",
        description="ClaudToolbox：将 14 个离线安全测试工具统一到一个桌面工具箱中启动。",
    )
    parser.add_argument("--version", action="store_true", help="显示版本并退出")
    parser.add_argument("--list", action="store_true", help="列出内置工具并退出")
    parser.add_argument("--check", action="store_true", help="校验工具目录与依赖后退出（不打开图形界面）")
    parser.add_argument("--tool", default=None, help="直接启动指定工具 id（也可用 claud-toolbox <id>）")
    parser.add_argument("extra", nargs=argparse.REMAINDER, help="传给被启动工具的参数（配合 --tool）")
    args = parser.parse_args(argv)

    from . import __version__
    from .catalog import TOOLS, find_tool, tools_root

    if args.version:
        print(f"ClaudToolbox {__version__}")
        return 0

    if args.list:
        for spec in TOOLS:
            location = tools_root() / spec.directory
            state = "ok" if location.is_dir() else "MISSING"
            print(f"{spec.id:12} {spec.category:6} {spec.name:12} [{state}] {spec.description}")
        return 0

    if args.check:
        from .runner import build_command

        failures = 0
        for spec in TOOLS:
            try:
                argv_cmd, cwd, _env = build_command(spec)
            except FileNotFoundError as exc:
                print(f"FAIL {spec.id}: {exc}")
                failures += 1
                continue
            if spec.needs_file is None:
                print(f"OK   {spec.id:12} {' '.join(argv_cmd)}  (cwd={cwd})")
            else:
                print(f"OK   {spec.id:12} {' '.join(argv_cmd)} <file>  (需要在界面中选择文件)")
        try:
            import PySide6  # noqa: F401

            print(f"PySide6: {PySide6.__version__}")
        except Exception as exc:  # pragma: no cover
            print(f"FAIL PySide6: {exc}")
            failures += 1
        return 1 if failures else 0

    target_id = args.tool
    if target_id is None and args.extra and not args.extra[0].startswith("-"):
        target_id = args.extra.pop(0)

    if target_id is not None:
        spec = find_tool(target_id)
        if spec is None:
            ids = ", ".join(s.id for s in TOOLS)
            print(f"claud-toolbox: 未知工具 {target_id!r}；可选：{ids}", file=sys.stderr)
            return 2
        from .runner import build_command

        try:
            cmd, cwd, env = build_command(spec, args.extra or None)
        except FileNotFoundError as exc:
            print(f"claud-toolbox: {exc}", file=sys.stderr)
            return 2
        import subprocess

        return subprocess.call(cmd, cwd=str(cwd), env=env)

    try:
        from .launcher import run_launcher
    except Exception as exc:
        print(f"无法导入 PySide6 / Qt 6：{exc}", file=sys.stderr)
        return 1
    return run_launcher(_icon_path())
