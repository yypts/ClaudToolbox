"""recon-tui 启动入口。"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .core.config import load_config
from .core.engine import ReconEngine
from .core.storage import SessionStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon-tui",
        description="授权 Web 信息侦察编排与证据聚合 Qt 6 桌面工具（仅限授权测试）",
    )
    parser.add_argument("--version", action="version", version=f"recon-tui {__version__}")
    parser.add_argument("--config", help="配置文件路径（默认 ~/.recon-tui/config.yaml）")
    parser.add_argument("--resume", action="store_true", help="启动时恢复最近会话")
    parser.add_argument(
        "--fallback-dir",
        action="store_true",
        help="显式选择目录发现内置降级模式（等价于在阶段面板选择“内置降级模式”）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        from .gui.app import ReconGuiApp
    except ImportError as exc:
        print(f"无法导入 recon-tui 依赖（PySide6 / Qt 6）：{exc}", file=sys.stderr)
        return 1
    cfg = load_config(args.config)
    engine = ReconEngine(cfg, SessionStore(cfg.session_dir))
    if args.fallback_dir:
        engine.options["directory_tool"] = "builtin"
        engine.log("warning", "启动参数 --fallback-dir：目录发现使用内置降级模式（用户显式选择）")
    app = ReconGuiApp(engine=engine, resume=bool(args.resume))
    return app.run()


if __name__ == "__main__":
    sys.exit(main())
