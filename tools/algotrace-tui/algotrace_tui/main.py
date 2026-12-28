"""Command-line entry point for algotrace-tui."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core.analysis import Analyzer
from .core.config import AppConfig
from .core.model import result_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="algotrace-tui",
        description=(
            "algotrace-tui — 授权分析用 RE 数据变换链追踪与 Python 骨架生成桌面 GUI。"
            "仅读取/反汇编目标文件，不执行目标，不自动求解 flag，不发送网络请求。"
        ),
    )
    parser.add_argument("binary", nargs="?", help="目标二进制（ELF / PE / Mach-O）")
    parser.add_argument("--version", action="version", version=f"algotrace-tui {__version__}")
    parser.add_argument("--check", action="store_true", help="无界面自检（规则/反汇编/链/代码骨架）后退出")
    parser.add_argument("--json", action="store_true", help="只输出分析结果 JSON（不启动 TUI）")
    parser.add_argument("--force", action="store_true", help="忽略缓存强制重新分析")
    parser.add_argument("--no-cache", action="store_true", help="禁用缓存读写")
    parser.add_argument("--home", default=None, help="覆盖 ~/.algotrace-tui 的用户目录")
    parser.add_argument("--config", default=None, help="指定 config.yaml")
    return parser


def _config(args: argparse.Namespace) -> AppConfig:
    return AppConfig.load(home=args.home, config_path=args.config)


def _check(analyzer: Analyzer) -> int:
    """Run a self-contained core smoke test without opening the TUI.

    Uses the bundled XOR fixture to exercise the real pipeline: loader,
    disassembler, input/compare detection, loop bounds, fingerprint, chain,
    forward/inverse/solve skeletons and the codegen text contract.  Nothing is
    executed except this Python checker; the target fixture is only read.
    """
    sample = Path(__file__).resolve().parent / "samples" / "xor_loop.elf"
    checks: list[tuple[str, bool, str]] = []
    if not sample.is_file():
        print(f"[FAIL] bundled sample missing: {sample}")
        return 1
    result = analyzer.analyze(sample, force=True)
    checks.append(("loader/disasm", result.binary is not None and bool(result.disassembly and result.disassembly.instructions), "ELF/x86_64 disassembled"))
    checks.append(("input point", any(p.kind == "fgets" for p in result.input_points), f"{len(result.input_points)} point(s)"))
    checks.append(("compare point + target", any(p.target_literal and len(p.target_literal) == 64 for p in result.compare_points), "32-byte hex target"))
    chain = result.chains[0] if result.chains else None
    checks.append(("transform chain", chain is not None and chain.detected_algorithm == "xor_single_byte", chain.detected_algorithm if chain else "missing"))
    step = chain.steps[0] if chain and chain.steps else None
    checks.append(("loop iterations=32", bool(step and step.loop_info and step.loop_info.get("iterations") == 32), str(step.loop_info if step else None)))
    checks.append(("is_invertible=yes", bool(chain and chain.is_invertible == "yes"), chain.is_invertible if chain else "missing"))
    fwd = result.skeleton(chain.id, "forward") if chain else None
    inv = result.skeleton(chain.id, "inverse") if chain else None
    sol = result.skeleton(chain.id, "solve") if chain else None
    checks.append(("forward skeleton", bool(fwd and "bytes(b ^ 0x5a for b in data)" in fwd.code and fwd.assumptions and fwd.warnings), fwd.id if fwd else "missing"))
    checks.append(("inverse skeleton", bool(inv and "bytes(b ^ 0x5a for b in data)" in inv.code), inv.id if inv else "missing"))
    checks.append(("solve skeleton", bool(sol and "TARGET = bytes.fromhex(" in sol.code and "def solve" in sol.code), sol.id if sol else "missing"))
    checks.append(("rules loaded", len(analyzer.rules.source_rules()) >= 5 and len(analyzer.rules.algorithm_rules()) >= 10, f"{len(analyzer.rules.table_rules())} tables"))

    # Codegen / text only: the generated code is never run here.
    text = fwd.code if fwd else ""
    checks.append(("skeleton is text only", bool(text) and "import os" not in text and "NotImplementedError" not in text.split("# 生成假设")[0], "not executed"))
    failed = 0
    for name, ok, detail in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
        if not ok:
            failed += 1
    print(f"algotrace-tui {__version__} self-check: {len(checks) - failed}/{len(checks)} passed")
    return 0 if failed == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    config = _config(args)
    try:
        analyzer = Analyzer(config=config, use_cache=(False if args.no_cache else None))
    except Exception as exc:
        print(f"配置/规则加载失败: {exc}", file=sys.stderr)
        return 2
    if args.check:
        try:
            return _check(analyzer)
        except Exception as exc:
            print(f"[FAIL] self-check error: {exc}", file=sys.stderr)
            return 1
    if args.json:
        if not args.binary:
            parser.error("--json 需要目标二进制路径")
        try:
            result = analyzer.analyze(args.binary, force=args.force)
        except Exception as exc:
            print(f"分析失败: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result_to_dict(result), ensure_ascii=False, indent=2))
        return 0
    try:
        from .gui import AlgoTraceGuiApp
    except Exception as exc:
        print(f"无法加载 CustomTkinter GUI: {exc}", file=sys.stderr)
        return 2
    app = AlgoTraceGuiApp(args.binary, analyzer=analyzer)
    try:
        app.mainloop()
    except Exception as exc:
        print(f"GUI 异常退出: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
