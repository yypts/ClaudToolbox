"""Input source detection (rules/sources.yaml)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..core.binary_loader import BinaryImage
from ..core.dataflow import DataflowState, FunctionDataflow, Value, analyze_function
from ..core.disasm_engine import Disassembly, Instruction, normalize_symbol
from ..core.model import InputPoint
from ..core.rules import Rules


@dataclass
class InputMetadata:
    point_id: str
    function_start: int
    address: int
    buffer_value: Value
    rule_id: str
    arg_index: int
    notes: list[str]


def build_dataflows(view: Disassembly) -> dict[int, FunctionDataflow]:
    flows: dict[int, FunctionDataflow] = {}
    for entry in view.function_entries:
        flow = analyze_function(view, entry)
        if flow is not None:
            flows[entry.start] = flow
    return flows


def _function_for(view: Disassembly, address: int):
    return view.function_at(address)


def _find_source_rule(rules: Rules, name: str | None) -> dict[str, Any] | None:
    normalized = normalize_symbol(name)
    if not normalized:
        return None
    best: dict[str, Any] | None = None
    for rule in rules.source_rules():
        for symbol in rule.get("symbols", []):
            if normalized == normalize_symbol(str(symbol)):
                return rule
        # versioned/libc prefixed symbol names (e.g. __isoc99_scanf)
    return best


def _describe_pointer(value: Value, image: BinaryImage) -> tuple[str, str | None]:
    """Return (human summary, section name) for a pointer-like value."""
    if value.kind == "stack":
        return value.text, "stack"
    if value.kind == "addr" and value.addr is not None:
        section = image.section_name(value.addr)
        return f"{value.addr:#x}({section})", section
    if value.kind == "arg":
        return value.text, None
    if value.kind == "ptr":
        return value.text, None
    if value.kind == "const" and value.const is not None:
        return hex(value.const), None
    if value.kind == "addr":
        return "unknown", None
    return "unknown", None


def _const(value: Value) -> int | None:
    if value.kind == "const" and value.const is not None:
        return int(value.const)
    return None


def _format_call(rule_kind: str, args: list[Value], image: BinaryImage) -> str:
    def show(v: Value) -> str:
        if v.kind == "addr" and v.addr is not None:
            return f"{v.addr:#x}"
        if v.kind == "const" and v.const is not None:
            return f"{v.const:#x}"
        if v.kind == "stack":
            return v.text
        if v.kind == "arg":
            return v.text
        return v.text if v.text != "unknown" else "?"

    if rule_kind == "fgets":
        return f"fgets(buf={show(args[0])}, size={show(args[1])}, stream={show(args[2]) if len(args) > 2 else '?'})"
    if rule_kind == "fread":
        return f"fread(ptr={show(args[0])}, size={show(args[1])}, nmemb={show(args[2])}, stream={show(args[3]) if len(args) > 3 else '?'})"
    if rule_kind == "read":
        return f"{'read'}(fd={show(args[0])}, buf={show(args[1])}, count={show(args[2])})"
    if rule_kind == "scanf":
        fmt = ""
        for v in args[:1]:
            if v.kind == "addr" and v.addr is not None:
                raw = image.read_cstring(v.addr, 64)
                if raw:
                    try:
                        fmt = f'\"{raw.decode("utf-8", errors="replace")}\", '
                    except Exception:
                        pass
        return f"scanf({fmt}buf={show(args[1]) if len(args) > 1 else '?'})"
    if rule_kind == "gets":
        return f"gets(buf={show(args[0])})"
    if rule_kind == "getline":
        return f"getline(lineptr={show(args[0])}, n={show(args[1]) if len(args) > 1 else '?'}, stream={show(args[2]) if len(args) > 2 else '?'})"
    return f"{rule_kind}({', '.join(show(a) for a in args)})"


def _buffer_size(rule: dict[str, Any], args: list[Value], view: Disassembly) -> int | None:
    size = None
    size_arg = rule.get("size_arg")
    count_arg = rule.get("count_arg")
    if size_arg is not None and int(size_arg) < len(args):
        size = _const(args[int(size_arg)])
    if count_arg is not None and int(count_arg) < len(args):
        count = _const(args[int(count_arg)])
        if size is not None and count is not None:
            size *= count
        elif size is None:
            size = count
    return size if size and size > 0 else None


def detect_input_points(
    view: Disassembly,
    rules: Rules,
    flows: dict[int, FunctionDataflow] | None = None,
) -> tuple[list[InputPoint], list[InputMetadata], list[str]]:
    flows = flows if flows is not None else build_dataflows(view)
    image = view.image
    points: list[InputPoint] = []
    meta: list[InputMetadata] = []
    logs: list[str] = []
    seen_calls: set[int] = set()

    for entry in view.function_entries:
        flow = flows.get(entry.start)
        if flow is None:
            continue
        func_insns = view.instructions_in_range(entry.start, entry.end)
        for insn in func_insns:
            if not insn.is_call:
                continue
            name = insn.target_name
            if not name:
                _target, name, _indirect = view.call_info(insn)
            rule = _find_source_rule(rules, name)
            if rule is None:
                continue
            args = flow.call_args(insn, 4)
            arg_index = int(rule.get("buffer_arg", 0))
            buffer_value = args[arg_index] if arg_index < len(args) else Value.unknown()
            if buffer_value.kind == "unknown" or buffer_value.kind == "ptr" and "call_return" in buffer_value.text:
                confidence = "low"
                logs.append(f"{entry.name}@{insn.address:#x}: 输入调用 {name} 的缓冲区参数无法静态解析，标低置信度")
            elif buffer_value.kind == "ptr":
                confidence = "low"
            else:
                confidence = str(rule.get("confidence", "medium"))
            target_buffer, _section = _describe_pointer(buffer_value, image)
            buffer_size = _buffer_size(rule, args, view)
            kind = str(rule.get("kind", "read"))
            call_expr = _format_call(kind, args, image)
            point = InputPoint(
                id=f"in_{len(points) + 1:04d}",
                kind=kind,
                function=entry.name,
                address=insn.address,
                call_expr=call_expr,
                target_buffer=target_buffer,
                buffer_size=buffer_size,
                confidence=confidence,
            )
            points.append(point)
            meta.append(InputMetadata(point.id, entry.start, insn.address, buffer_value,
                                      str(rule.get("id", kind)), arg_index, []))
            seen_calls.add(insn.address)

    # Direct syscall(SYS_read) style sources.
    syscall_rule = next((r for r in rules.source_rules() if r.get("kind") == "syscall_read"), None)
    if syscall_rule is not None and not any(p.kind in {"syscall_read"} for p in points):
        for entry in view.function_entries:
            flow = flows.get(entry.start)
            if flow is None:
                continue
            for insn in view.instructions_in_range(entry.start, entry.end):
                if not insn.is_syscall:
                    continue
                state = flow.state_before(insn)
                # x86-64 SYS_read = 0; rax is the syscall number.
                num = state.reg("rax")
                if num.kind != "const" or num.const != 0:
                    continue
                args = [state.reg(r) for r in ("rdi", "rsi", "rdx")]
                buffer_value = args[1]
                if buffer_value.kind == "unknown":
                    continue
                target_buffer, _ = _describe_pointer(buffer_value, image)
                bsize = _const(args[2])
                point = InputPoint(
                    id=f"in_{len(points) + 1:04d}", kind="syscall_read", function=entry.name,
                    address=insn.address, call_expr=f"syscall(SYS_read, fd={args[0].pretty()}, buf={target_buffer}, count={args[2].pretty()})",
                    target_buffer=target_buffer, buffer_size=bsize if bsize and bsize > 0 else None,
                    confidence="medium",
                )
                points.append(point)
                meta.append(InputMetadata(point.id, entry.start, insn.address, buffer_value, "syscall_read", 1, []))

    # argv input: only when main actually consumes argc/argv-ish registers.
    if not points:
        argv_cfg = rules.sources.get("argv", {})
        if argv_cfg.get("enabled", True):
            main_entry = next((f for f in view.function_entries if f.name in {"main", "_main"}), None)
            if main_entry is not None and _main_uses_argv(view, main_entry.start, main_entry.end):
                point = InputPoint(
                    id=f"in_{len(points) + 1:04d}", kind="argv",
                    function=main_entry.name, address=main_entry.start,
                    call_expr="argv[1]（main 的第二个参数）", target_buffer="argv[1]",
                    buffer_size=None, confidence=str(argv_cfg.get("confidence", "medium")),
                )
                points.append(point)
                meta.append(InputMetadata(point.id, main_entry.start, main_entry.start,
                                          Value(kind="arg", text="argv[1]"), "argv", 0, []))
                logs.append("未识别到显式输入调用；main 使用 argv，按 argv[1] 作为输入源（需人工确认索引）")

    # Runtime-dependent data sources: only warning, never an input point.
    runtime = rules.sources.get("runtime", {})
    runtime_syms = {normalize_symbol(s) for s in runtime.get("sources", [])}
    for insn in view.instructions:
        if insn.is_call:
            name = insn.target_name or (view.call_info(insn)[1] or "")
            if normalize_symbol(name) in runtime_syms:
                logs.append(f"{view.function_name(insn.address)}@{insn.address:#x}: 调用 {normalize_symbol(name)}（运行时数据）；若参与密钥生成，静态分析无法还原，需动态 dump")

    points.sort(key=lambda p: (p.address, p.id))
    # Re-number after sorting stable ids.
    id_map = {}
    for idx, point in enumerate(points, 1):
        old = point.id
        point.id = f"in_{idx:04d}"
        id_map[old] = point.id
    for item in meta:
        item.point_id = id_map.get(item.point_id, item.point_id)
    return points, meta, logs


def _main_uses_argv(view: Disassembly, start: int, end: int) -> bool:
    insns = view.instructions_in_range(start, end)
    if not insns:
        return False
    # Check the prologue and first instructions for consumption of edi/rdi
    # (argc) or rsi/rsi (argv), excluding the standard stack canary setup.
    window = insns[:16]
    for insn in window:
        if insn.is_call or insn.is_jump or insn.is_ret:
            break
        if insn.mnemonic in {"mov", "movsx", "movsxd", "movzx", "lea"} and len(insn.operands) >= 2:
            src = insn.operands[1]
            if src.kind == "reg" and (src.reg or "").lower() in {"edi", "rdi", "esi", "rsi", "edi", "rsi"}:
                dest = insn.operands[0]
                # push rbp / save callee registers are not argv use.
                if dest.kind in {"mem", "reg"}:
                    if dest.kind == "reg" and (dest.reg or "").lower() in {"rbp", "rsp"}:
                        continue
                    return True
        if insn.mnemonic in {"cmp", "test"}:
            regs = [op.reg for op in insn.operands if op.kind == "reg"]
            if any((r or "").lower() in {"edi", "rdi", "esi", "rsi"} for r in regs):
                return True
    return False
