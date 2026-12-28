"""Command-line entry point for taint-tui."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__
from .core.binary_loader import BinaryLoadError
from .core.config import AppConfig, load_config
from .core.model import AnalysisResult, dataclass_to_dict
from .core.runner import analyze_file


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="taint-tui",
        description=(
            "taint-tui — Pwn 二进制静态污点追踪桌面 GUI（ELF/PE/Mach-O，capstone 静态反汇编）。"
            " 仅做输入源→寄存器/栈槽→sink 的可控性分析；不执行目标、不启动进程、不生成 exploit。"
        ),
    )
    p.add_argument("binary", help="待分析的 ELF / PE / Mach-O 文件")
    p.add_argument("--version", action="version", version=f"taint-tui {__version__}")
    p.add_argument("--config", metavar="PATH", help="配置文件路径（默认 ~/.taint-tui/config.yaml）")
    p.add_argument("--no-cache", action="store_true", help="不读取也不写入分析缓存")
    p.add_argument("--angr", action="store_true", help="显式启用 angr 增强（需要环境已安装 angr；不启动真实进程）")
    p.add_argument("--max-depth", type=int, help="覆盖最大传播步骤数")
    p.add_argument("--max-paths", type=int, help="覆盖最大 TaintPath 数")
    p.add_argument("--max-rounds", type=int, help="覆盖最大跨函数传播轮数")
    p.add_argument("--angr-timeout", type=float, help="覆盖 angr 超时秒数")
    p.add_argument("--rules-dir", metavar="DIR", help="覆盖用户规则目录（默认 ~/.taint-tui/rules）")
    p.add_argument("--headless", action="store_true", help="不启动 TUI，只输出静态可控性摘要（适合脚本/CI）")
    p.add_argument("--json", metavar="PATH", help="与 --headless 配合，将完整 AnalysisResult 写入 JSON 文件")
    return p


def _apply_overrides(cfg: AppConfig, args: argparse.Namespace) -> AppConfig:
    updates = {}
    if args.max_depth is not None:
        updates["max_propagation_depth"] = max(4, int(args.max_depth))
    if args.max_paths is not None:
        updates["max_paths"] = max(1, int(args.max_paths))
    if args.max_rounds is not None:
        updates["max_rounds"] = max(1, int(args.max_rounds))
    if args.angr_timeout is not None:
        updates["angr_timeout"] = max(1.0, float(args.angr_timeout))
    if args.angr:
        updates["angr_enabled"] = True
    if args.rules_dir:
        updates["rules_dir"] = args.rules_dir
    if args.no_cache:
        updates["cache_enabled"] = False
    return replace(cfg, **updates) if updates else cfg


def _print_headless(result: AnalysisResult, cache_hit: bool, logs: list[str]) -> None:
    b = result.binary
    print(f"taint-tui {__version__}  (static controllability analysis only)")
    print(f"file: {b.path}")
    print(f"sha256: {b.sha256}")
    print(f"format: {b.file_type}  arch: {b.arch}  bits: {b.bits}  endian: {b.endianness}  pie: {b.is_pie}")
    print(f"entry: {hex(b.entry_point) if b.entry_point is not None else '?'}")
    print(f"protections: {', '.join(b.protections) or 'unknown'}")
    print(f"cache: {'hit' if cache_hit else 'miss/disabled'}")
    print(f"functions: {len(result.functions)}  sources: {len(result.sources)}  sinks: {len(result.sinks)}  paths: {len(result.paths)}")
    print("\n[Input sources]")
    for s in result.sources:
        print(f"  {s.id}  {s.kind:12s} {s.confidence:6s}  {s.call_expr}  ->  {s.target_buffer}  size={s.buffer_size}")
    print("\n[TaintPaths]")
    for p in result.paths:
        chain = " -> ".join(p.function_chain)
        off = "?" if p.offset is None else f"+0x{p.offset:x}"
        sink = result.sink_by_id(p.sink)
        src = result.source_by_id(p.source)
        sink_desc = f"{p.sink} [{sink.kind}]" if sink is not None else p.sink
        src_desc = f"{p.source} [{src.kind}]" if src is not None else p.source
        print(f"  {p.id}  [{p.source_module}] {src_desc} -> {sink_desc}  offset={off}  confidence={p.confidence}  chain={chain}")
        if sink is not None:
            print(f"      sink: {sink.instruction}  operand={sink.tainted_operand}  function={sink.function}")
        for lim in p.limitations:
            print(f"      limitation: {lim}")
    if result.warnings:
        print("\n[Warnings]")
        for w in result.warnings:
            print("  ! " + w)
    if logs:
        print("\n[Cache/runner logs]")
        for line in logs:
            print("  " + line)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    binary = Path(args.binary).expanduser()
    if not binary.is_file():
        print(f"taint-tui: 文件不存在: {args.binary}", file=sys.stderr)
        return 2
    try:
        cfg = load_config(args.config)
        cfg = _apply_overrides(cfg, args)
    except Exception as exc:
        print(f"taint-tui: 配置加载失败: {exc}", file=sys.stderr)
        return 2

    if args.headless:
        try:
            outcome = analyze_file(str(binary), cfg, use_cache=not args.no_cache)
        except BinaryLoadError as exc:
            print(f"taint-tui: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            print(f"taint-tui: 分析失败: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        _print_headless(outcome.result, outcome.cache_hit, outcome.logs)
        if args.json:
            try:
                out = Path(args.json).expanduser()
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(json.dumps(dataclass_to_dict(outcome.result), ensure_ascii=False, indent=2), encoding="utf-8")
                print(f"\nJSON written: {out}")
            except OSError as exc:
                print(f"taint-tui: 写入 JSON 失败: {exc}", file=sys.stderr)
                return 1
        return 0

    # Import the GUI lazily so --headless can run without a display.
    try:
        from .gui import TaintGuiApp
    except Exception as exc:
        print(f"taint-tui: 无法加载 CustomTkinter GUI: {exc}", file=sys.stderr)
        return 1
    app = TaintGuiApp(
        str(binary),
        config=cfg,
        config_path=args.config,
        use_cache=not args.no_cache,
        angr_override=True if args.angr else None,
    )
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
