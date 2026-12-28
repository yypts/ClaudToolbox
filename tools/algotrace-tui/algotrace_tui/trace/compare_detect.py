"""Compare-site detection and target ciphertext extraction.

`memcmp`/`strcmp`/`strncmp` call arguments are resolved through the
intraprocedural dataflow tracker.  A pointer into .rodata/.data yields a
literal target; a stack/argument pointer yields ``target_literal = None`` and
a note that the target is generated at runtime.  Hand-written byte compare
loops are recognised with a conservative loop-shape heuristic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.binary_loader import BinaryImage
from ..core.dataflow import FunctionDataflow, Value, canon_reg
from ..core.disasm_engine import Disassembly, Instruction, normalize_symbol
from ..core.model import ComparePoint
from ..core.rules import Rules
from ..trace.input_detect import build_dataflows
from ..trace.loop_detect import DetectedLoop

MAX_LITERAL_BYTES = 256


@dataclass
class CompareMetadata:
    point_id: str
    function_start: int
    address: int
    kind: str
    target_length: int | None
    literal_address: int | None
    buffer_text: str
    is_loop: bool = False
    notes: list[str] = field(default_factory=list)


def _find_rule(rules: Rules, name: str | None) -> dict[str, Any] | None:
    normalized = normalize_symbol(name)
    if not normalized:
        return None
    for rule in rules.compare_rules():
        for symbol in rule.get("symbols", []):
            if normalized == normalize_symbol(str(symbol)):
                return rule
    return None


def _arg_address(value: Value, image: BinaryImage) -> int | None:
    if value.kind == "addr" and value.addr is not None:
        return value.addr
    if value.kind == "const" and value.const is not None and image.is_data_address(value.const):
        return value.const
    return None


def _describe_arg(value: Value, image: BinaryImage, *, literal: bool = False, buffer: bool = False) -> str:
    if value.kind == "stack":
        suffix = "（输入/变换缓冲区）" if buffer else "（栈）"
        return f"{value.text}{suffix}"
    if value.kind == "arg":
        return f"{value.text}（函数参数）"
    if value.kind == "addr" and value.addr is not None:
        section = image.section_name(value.addr)
        if literal:
            suffix = " 字面量" if section not in {"stack"} else ""
            return f"{value.addr:#x}（{section}{suffix}）"
        return f"{value.addr:#x}（{section}）"
    if value.kind == "const" and value.const is not None:
        return f"{value.const:#x}"
    if value.kind == "ptr":
        return f"{value.text}（未解析指针）"
    return "unknown（未解析）"


def _read_literal(image: BinaryImage, address: int, length: int | None, kind: str) -> tuple[bytes | None, list[str]]:
    notes: list[str] = []
    if address in image.got_symbols or address in image.reloc_symbols:
        notes.append("指针指向 GOT/重定位槽，未把槽内容误当目标密文")
        return None, notes
    if kind == "strcmp":
        raw = image.read_cstring(address, MAX_LITERAL_BYTES + 1)
        if raw is None:
            return None, notes
        if len(raw) > MAX_LITERAL_BYTES:
            notes.append(f"字面量超过 {MAX_LITERAL_BYTES} 字节，已截断")
            raw = raw[:MAX_LITERAL_BYTES]
        return raw, notes
    if length is None:
        return None, notes
    if length <= 0:
        return None, notes
    want = min(int(length), MAX_LITERAL_BYTES)
    raw = image.read_va(address, want)
    if raw is None:
        return None, notes
    if len(raw) < int(length):
        notes.append(f"读取到 {len(raw)}/{int(length)} 字节，可能跨越节边界")
    if int(length) > MAX_LITERAL_BYTES:
        notes.append(f"目标长度 {length} 超过 {MAX_LITERAL_BYTES} 字节，已截断")
    return raw, notes


def detect_compare_points(
    view: Disassembly,
    rules: Rules,
    flows: dict[int, FunctionDataflow] | None = None,
    loops: list[DetectedLoop] | None = None,
) -> tuple[list[ComparePoint], list[CompareMetadata], list[str]]:
    flows = flows if flows is not None else build_dataflows(view)
    image = view.image
    points: list[ComparePoint] = []
    meta: list[CompareMetadata] = []
    logs: list[str] = []

    # --- imported / PLT compare calls
    for entry in view.function_entries:
        flow = flows.get(entry.start)
        if flow is None:
            continue
        for insn in view.instructions_in_range(entry.start, entry.end):
            if not insn.is_call:
                continue
            name = insn.target_name
            if not name:
                _target, name, _indirect = view.call_info(insn)
            rule = _find_rule(rules, name)
            if rule is None:
                continue
            kind = str(rule.get("kind", "memcmp"))
            if kind not in {"memcmp", "strcmp", "strncmp"}:
                continue
            left_idx = int(rule.get("left_arg", 0))
            right_idx = int(rule.get("right_arg", 1))
            len_idx = rule.get("length_arg")
            args = flow.call_args(insn, max(left_idx, right_idx, int(len_idx) if len_idx is not None else 0) + 1)
            left = args[left_idx] if left_idx < len(args) else Value.unknown()
            right = args[right_idx] if right_idx < len(args) else Value.unknown()
            length: int | None = None
            if len_idx is not None:
                li = int(len_idx)
                if li < len(args) and args[li].kind == "const" and args[li].const is not None:
                    length = int(args[li].const)
            left_addr = _arg_address(left, image)
            right_addr = _arg_address(right, image)
            literal_side: Value | None = None
            literal_addr: int | None = None
            buffer_side: Value | None = None
            buffer_first = True
            # Prefer the right argument as target literal (memcmp(buf, target, n)).
            if right_addr is not None:
                literal_side, literal_addr = right, right_addr
                buffer_side = left
                buffer_first = True
            elif left_addr is not None:
                literal_side, literal_addr = left, left_addr
                buffer_side = right
                buffer_first = False
            else:
                buffer_side = left
            raw = None
            read_notes: list[str] = []
            if literal_addr is not None:
                raw, read_notes = _read_literal(image, literal_addr, length, "strcmp" if kind == "strcmp" else kind)
            target_literal = raw.hex() if raw is not None else None
            notes_list = list(read_notes)
            if target_literal is None:
                if literal_addr is not None and length is None and kind != "strcmp":
                    notes_list.append("比较长度运行时确定，未提取目标密文")
                elif literal_addr is None:
                    notes_list.append("目标为运行时计算/非字面量，需动态 dump")
            if buffer_side is None or buffer_side.kind == "unknown":
                notes_list.append("比较参数未能完整静态解析，需人工确认")
            buffer_desc = _describe_arg(buffer_side or Value.unknown(), image, buffer=True)
            if literal_addr is not None:
                literal_desc = _describe_arg(literal_side or Value.unknown(), image, literal=True)
            elif literal_side is not None:
                literal_desc = _describe_arg(literal_side, image)
            else:
                literal_desc = _describe_arg(right, image)
            # Build a readable call expression using the positional arguments.
            def show(v: Value) -> str:
                if v.kind == "const" and v.const is not None:
                    return f"{v.const:#x}"
                return _describe_arg(v, image)
            call_expr = f"{normalize_symbol(name)}({', '.join(show(a) for a in args[: max(3, len(args))])})"
            if target_literal is not None and length is not None and len(raw or b"") >= 4:
                preview = (raw or b"")[:24]
                printable = "".join(chr(c) if 32 <= c < 127 else "." for c in preview)
                notes_list.append(f"目标密文 {len(raw or b'')} 字节；前 {len(preview)} 字节 ASCII: {printable}")
            conf = "high" if (target_literal is not None and literal_addr is not None) else ("medium" if literal_addr is not None else "low")
            if kind == "strcmp" and target_literal is None:
                conf = "medium"
            point = ComparePoint(
                id=f"cmp_{len(points) + 1:04d}", kind=kind, function=entry.name, address=insn.address,
                call_expr=call_expr, operand1=buffer_desc, operand2=literal_desc,
                target_literal=target_literal, confidence=conf, notes="；".join(notes_list),
            )
            points.append(point)
            meta.append(CompareMetadata(point.id, entry.start, insn.address, kind, length, literal_addr,
                                        buffer_side.text if buffer_side else "unknown", False, notes_list))
            if target_literal is None:
                logs.append(f"{entry.name}@{insn.address:#x}: 比较点 {kind} 目标密文未提取（运行时/非字面量）")

    # --- hand-written byte/word compare loops
    if loops is None:
        from .loop_detect import detect_loops
        loops = detect_loops(view, rules, flows)
    for det in loops:
        entry = view.function_at(det.header)
        if entry is None:
            continue
        insns = det.loop.instructions
        if len(insns) < 3 or len(insns) > 120:
            continue
        # Transform-like loops are not compare loops.
        from ..algos.common import ROTATE_MNEMONICS, SHIFT_MNEMONICS, actual_xors, has_mnemonic, table_uses_in
        if actual_xors(insns) or has_mnemonic(insns, ROTATE_MNEMONICS) or any(i.mnemonic in {"mul", "imul"} for i in insns):
            continue
        flow = flows.get(entry.start)
        cmp_insns = [i for i in insns if i.mnemonic in {"cmp", "cmpsb", "cmpsw", "cmpsd", "cmpsq", "test", "subs", "tst"}]
        non_counter_cmps = []
        for ci in cmp_insns:
            # Ignore scalar stack counter comparisons such as cmp [rbp-4], 0x1f.
            if ci.mnemonic == "cmp" and len(ci.operands) >= 2:
                a, b = ci.operands[0], ci.operands[1]
                if a.kind == "mem" and a.mem and canon_reg(a.mem.base) in {"rbp", "rsp"} and a.mem.index is None:
                    continue
            non_counter_cmps.append(ci)
        if not non_counter_cmps:
            continue
        # Resolve static data reads and stack buffer reads.
        data_addrs: list[int] = []
        buffer_text = None
        compare_imms: list[int] = []
        for insn in insns:
            state = flow.state_before(insn) if flow is not None else None
            for op in insn.operands:
                if op.kind == "mem" and op.mem:
                    ref = op.mem
                    if canon_reg(ref.base) in {"rbp", "rsp"} and ref.index is not None and buffer_text is None:
                        buffer_text = ref.text
                    addr = ref.absolute
                    if addr is None and state is not None and ref.base and canon_reg(ref.base) not in {"rbp", "rsp"}:
                        bv = state.reg(ref.base)
                        if bv.kind == "addr" and bv.addr is not None:
                            addr = bv.addr + ref.disp
                    if addr is not None and image.is_data_address(addr) and addr not in image.got_symbols:
                        data_addrs.append(addr)
            if insn in non_counter_cmps:
                for o in insn.operands:
                    if o.kind == "imm" and o.imm is not None:
                        compare_imms.append(int(o.imm))
        # A compare loop needs at least one data-like memory read (buffer or target).
        if not data_addrs and not compare_imms:
            continue
        target_bytes: bytes | None = None
        literal_addr = None
        length = det.iterations if det.iterations is not None and det.iterations <= MAX_LITERAL_BYTES else None
        if data_addrs:
            literal_addr = min(data_addrs)
            if length is not None:
                raw = image.read_va(literal_addr, length)
                if raw is not None:
                    target_bytes = raw
            if target_bytes is None:
                raw = image.read_va(literal_addr, min(64, MAX_LITERAL_BYTES))
                if raw:
                    # Stop at NUL / non-printable padding only as a best effort.
                    target_bytes = raw.split(b"\x00", 1)[0] or raw[:16]
        elif compare_imms:
            byte_vals = [v & 0xFF for v in compare_imms]
            target_bytes = bytes(byte_vals)
            length = len(byte_vals)
        target_literal = target_bytes.hex() if target_bytes else None
        notes = []
        if target_literal is None:
            if length is None:
                notes.append("比较循环次数/目标长度运行时确定，未提取完整目标密文")
            else:
                notes.append("未能解析目标字面量地址，目标可能运行时生成")
        notes.append("手写比较循环（cmp + 条件跳转 + 索引递增）；需确认比较方向与提前退出条件")
        op2 = f"{literal_addr:#x}（字面量表读取）" if literal_addr is not None else ("立即数序列" if compare_imms else "unknown（运行时目标）")
        op1 = (buffer_text + "（输入/变换缓冲区）") if buffer_text else "unknown（循环内缓冲区）"
        point = ComparePoint(
            id=f"cmp_{len(points) + 1:04d}", kind="byte_loop_cmp", function=entry.name,
            address=non_counter_cmps[0].address,
            call_expr=f"loop compare @ {det.header:#x} (iterations={det.iterations})",
            operand1=op1, operand2=op2, target_literal=target_literal,
            confidence="medium" if target_literal is not None else "low", notes="；".join(notes),
        )
        points.append(point)
        meta.append(CompareMetadata(point.id, entry.start, point.address, "byte_loop_cmp", length, literal_addr,
                                    buffer_text or "unknown", True, notes))
        if target_literal is None:
            logs.append(f"{entry.name}@{point.address:#x}: 手写比较循环目标密文未完整提取")

    # Deterministic numbering by address after sorting.
    order = sorted(range(len(points)), key=lambda i: (points[i].address, points[i].kind))
    points = [points[i] for i in order]
    meta_by_old = {m.point_id: m for m in meta}
    id_map = {}
    for idx, p in enumerate(points, 1):
        old = p.id
        p.id = f"cmp_{idx:04d}"
        id_map[old] = p.id
    new_meta = []
    for m in meta:
        m.point_id = id_map.get(m.point_id, m.point_id)
        new_meta.append(m)
    new_meta.sort(key=lambda m: (m.address, m.kind))
    return points, new_meta, logs


def _extraction_stub(view):
    return None
