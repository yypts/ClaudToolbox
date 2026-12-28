"""XOR-loop recognition."""

from __future__ import annotations

from typing import Any

from ..core.dataflow import FunctionDataflow, Value, canon_reg
from ..core.disasm_engine import Disassembly, Instruction
from ..core.model import ConstantTable
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction
from ..trace.loop_detect import DetectedLoop
from .base import StepCandidate
from .common import (
    ROTATE_MNEMONICS, SHIFT_MNEMONICS, actual_xors, has_mnemonic, immediate_operands,
    is_actual_xor, loop_metadata, resolve_table_at, table_uses_in,
)


def _data_unit_word(unit: int | None) -> str:
    return {1: "byte", 2: "word", 4: "dword", 8: "qword"}.get(unit or 1, f"{unit}-byte")


def _xor_key_from_state(insn: Instruction, flow: FunctionDataflow | None) -> tuple[str, int | None, int | None]:
    """Inspect the source operand of an XOR instruction.

    Returns (kind, immediate, source_address_hint) where kind is one of
    immediate / runtime / memory.
    """
    if len(insn.operands) < 2:
        return "runtime", None, None
    src = insn.operands[1]
    if src.kind == "imm" and src.imm is not None:
        return "immediate", int(src.imm), None
    if flow is not None and src.kind == "reg":
        value = flow.state_before(insn).reg(src.reg)
        if value.kind == "const" and value.const is not None:
            return "immediate", int(value.const), None
        if value.kind == "addr" and value.addr is not None:
            return "memory", None, value.addr
    if src.kind == "mem" and src.mem and src.mem.absolute is not None:
        return "memory", None, src.mem.absolute
    return "runtime", None, None


def classify_xor_loop(
    view: Disassembly,
    entry,
    det: DetectedLoop,
    flow: FunctionDataflow | None,
    extraction: ConstantExtraction,
    rules: Rules,
) -> StepCandidate | None:
    insns = det.loop.instructions
    xors = [i for i in insns if is_actual_xor(i)]
    if not xors:
        return None
    # Leave ARX/Feistel/S-box shapes to their more specific classifiers.
    if has_mnemonic(insns, ROTATE_MNEMONICS):
        return None
    if has_mnemonic(insns, SHIFT_MNEMONICS):
        # Check whether shifts are only register clearing; actual data shifts
        # imply an ARX/hash pattern rather than a plain XOR loop.
        data_shifts = [i for i in insns if i.mnemonic in SHIFT_MNEMONICS and not _is_shift_of_self(i)]
        if data_shifts:
            return None
    if len(xors) > 2:
        return None
    if any(i.mnemonic in {"imul", "mul"} for i in insns):
        return None
    uses = table_uses_in(view, entry, flow, extraction, insns)
    # If the loop indexes an S-box / permutation table, another classifier
    # owns this loop.
    referenced = {u.table.id: u.table for u in uses}
    if any(t.kind in {"sbox", "inv_sbox", "base64_table", "crc_table"} for t in referenced.values()):
        return None

    # Find the XOR whose destination is data memory, if any.  Register-only
    # XORs (e.g. flag manipulation) are not transform steps on their own.
    mem_xors = [i for i in xors if i.dest_mem is not None]
    chosen = mem_xors[0] if mem_xors else xors[0]
    key_kind, imm, source_addr = _xor_key_from_state(chosen, flow)
    unit = det.data_unit or (chosen.dest_mem.size if chosen.dest_mem and chosen.dest_mem.size else 1) or 1

    table: ConstantTable | None = None
    key_bytes: bytes | None = None
    if key_kind == "immediate":
        if imm is None or imm == 0:
            return None
        if imm > 0xFFFFFFFF:
            imm &= 0xFFFFFFFF
        key_bytes = int(imm).to_bytes(max(1, unit if unit in {1, 2, 4, 8} else 1), "little")[: max(1, unit if unit in {1, 2, 4, 8} else 1)]
        # Immediate keys wider than one byte still live in a single register;
        # keep the effective period tied to the data unit.
    elif key_kind == "memory" and source_addr is not None:
        table = resolve_table_at(source_addr, extraction, slack=0)
        if table is None:
            raw = view.image.read_va(source_addr, max(1, unit))
            if raw:
                key_bytes = raw
        else:
            key_bytes = table.values
    else:
        # A register key loaded from a table inside/above the loop.
        key_tables = [u.table for u in uses if u.table.kind in {"xor_key", "unknown"} or u.table.matched_algorithm in {None, "key_material"}]
        # Prefer tables whose access is a byte load feeding XOR, and ignore
        # permutation/S-box tables.
        key_tables = [t for t in key_tables if t.kind not in {"sbox", "inv_sbox", "permutation"}]
        if key_tables:
            table = key_tables[0]
            key_bytes = table.values
            key_kind = "memory"
        elif source_addr is not None:
            table = resolve_table_at(source_addr, extraction, slack=0)
            if table:
                key_bytes = table.values
                key_kind = "memory"
            else:
                raw = view.image.read_va(source_addr, max(1, unit))
                if raw:
                    key_bytes = raw
                    key_kind = "memory"
    if key_kind == "immediate" and key_bytes is not None and len(key_bytes) > 1 and any(b == 0 for b in key_bytes[1:]):
        # A 32-bit XOR such as `xor eax, 0x5a` operating on bytes still has a
        # single-byte effective key.
        key_bytes = key_bytes[:1]

    is_multi = table is not None and len(table.values) > 1
    if key_kind == "memory" and key_bytes is not None and len(key_bytes) > 1:
        is_multi = True
    data_word = _data_unit_word(unit)
    if key_kind == "immediate":
        key_value = int.from_bytes(key_bytes[: min(len(key_bytes), 4)], "little") if key_bytes else int(imm or 0)
        operation = f"xor {data_word} with {key_value:#x}" if unit in {1, 2, 4, 8} else f"xor {unit}-byte with {key_value:#x}"
        summary = f"buf[i] ^= {key_value:#x}"
        algorithm = "xor_single_byte" if unit == 1 and key_value <= 0xFF else "XOR"
        period = 1
        runtime_key = False
        conf = "high" if det.iterations is not None else "low"
    elif is_multi and key_bytes is not None:
        period = len(key_bytes)
        preview = key_bytes[:16].hex()
        operation = f"xor {data_word} with key[i % {period}]" + (f"（表 {table.id if table else 'inline'}，{preview}…）" if table else "（内联密钥）")
        summary = f"buf[i] ^= key[i % {period}] (key={preview}…)"
        algorithm = "xor_multi_byte"
        runtime_key = False
        conf = "high" if det.iterations is not None else "low"
    elif key_kind == "memory" and key_bytes is not None and len(key_bytes) == 1:
        period = 1
        key_value = key_bytes[0]
        operation = f"xor {data_word} with {key_value:#x} (loaded key byte)"
        summary = f"buf[i] ^= {key_value:#x}"
        algorithm = "xor_single_byte" if unit == 1 else "XOR"
        runtime_key = False
        conf = "high" if det.iterations is not None else "low"
    else:
        period = None
        key_value = None
        operation = f"xor {data_word} with register/runtime key stream"
        summary = f"buf[i] ^= runtime_keystream[i]"
        algorithm = "XOR"
        runtime_key = True
        conf = "low"

    meta: dict[str, Any] = {
        "key_imm": key_value if key_kind == "immediate" else None,
        "key_bytes": key_bytes.hex() if key_bytes else None,
        "key_period": period,
        "unit": unit,
        "runtime_key": runtime_key,
        "key_table_id": table.id if table else None,
        "xor_count": len(xors),
    }
    notes = []
    if det.iterations is None:
        notes.append("循环次数运行时确定，请确认")
    if runtime_key:
        notes.append("密钥由寄存器/运行时计算，需动态 dump")
    if key_kind == "memory" and table is None and key_bytes and len(key_bytes) <= 4:
        notes.append("密钥从内联/静态数据直接读取，未匹配标准表")
    if det.data_unit is None:
        notes.append("未能静态确认数据单元宽度，按指令内存操作数宽度推断")

    return StepCandidate(
        function=entry.name, function_start=entry.start, address=det.header,
        kind="xor", operation=operation, operand_summary=summary,
        operand_address=(table.address if table else (source_addr if source_addr is not None else chosen.address)),
        loop_info=loop_metadata(det), confidence=conf, notes="；".join(notes),
        algorithm=algorithm, variant=None, invertible="yes",
        tables=[table.id] if table else [],
        metadata={**meta, "loop_header": det.header, "loop_start": det.loop_start, "loop_end": det.loop_end},
    )


def _is_shift_of_self(insn: Instruction) -> bool:
    # `shl rax, 1` used for address scaling is indistinguishable here; plain
    # XOR classifiers only skip shifts when combined with rotations/xors, so
    # keep all immediate shifts as data shifts for safety.
    return False


def classify_straight_line_xor(
    view: Disassembly,
    entry,
    flow: FunctionDataflow | None,
    extraction: ConstantExtraction,
    rules: Rules,
) -> StepCandidate | None:
    """Recognise a single non-loop memory XOR (low confidence).

    This is intentionally narrow: one memory-destination XOR with an
    immediate in a function with no loops.  More complex straight-line code
    is left to the user/disassembler rather than over-claimed.
    """
    insns = view.instructions_in_range(entry.start, entry.end)
    candidates: list[tuple[Instruction, int, int]] = []
    for insn in insns:
        if not is_actual_xor(insn):
            continue
        dest = insn.dest_mem
        if dest is None or dest.size not in {1, 2, 4, 8}:
            continue
        src = insn.operands[1] if len(insn.operands) > 1 else None
        if src is None or src.kind != "imm" or not src.imm:
            continue
        # Ignore XORs against stack slots that look like scalar locals
        # (small offsets near rbp are ambiguous); index-based buffer access is
        # the common transform shape.
        candidates.append((insn, int(src.imm), dest.size))
    if len(candidates) != 1:
        return None
    insn, imm, unit = candidates[0]
    if imm > 0xFFFFFFFF:
        return None
    key_bytes = int(imm).to_bytes(unit, "little") if unit in {1, 2, 4, 8} else int(imm).to_bytes(1, "little")
    if unit > 1 and any(b == 0 for b in key_bytes[1:]):
        key_bytes = key_bytes[:1]
        unit = 1
    value = int.from_bytes(key_bytes, "little")
    summary = f"{insn.operands[0].mem.text} ^= {value:#x}"
    return StepCandidate(
        function=entry.name, function_start=entry.start, address=insn.address,
        kind="xor", operation=f"xor {_data_unit_word(unit)} with {value:#x}",
        operand_summary=summary, operand_address=insn.address, loop_info=None,
        confidence="low", notes="单条 XOR 指令，未观察到循环；可能属于更大变换的一部分，请结合反汇编确认",
        algorithm="xor_single_byte" if unit == 1 else "XOR", variant=None, invertible="yes",
        metadata={"key_imm": value, "key_bytes": key_bytes.hex(), "key_period": 1, "unit": unit,
                  "runtime_key": False, "key_table_id": None, "xor_count": 1, "single_instruction": True},
    )
