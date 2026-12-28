"""Shared instruction/table helpers for the fingerprint modules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from ..core.dataflow import FunctionDataflow, Value, canon_reg
from ..core.disasm_engine import Disassembly, Instruction
from ..core.model import ConstantTable
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction, TableRef
from ..trace.loop_detect import DetectedLoop

XOR_MNEMONICS = {"xor", "eor", "veor", "xeor"}
VECTOR_XOR = {"xorps", "xorpd", "pxor", "vpxor", "vxorps", "vxorpd"}
ADD_MNEMONICS = {"add", "adds", "sadd", "vadd"}
SUB_MNEMONICS = {"sub", "subs", "ssub", "vsub"}
MUL_MNEMONICS = {"mul", "imul", "mulh", "mulhu", "smulh", "umulh"}
SHIFT_MNEMONICS = {"shl", "sal", "shr", "sar", "lsl", "lsr", "asr", "sll", "srl", "sra"}
ROTATE_MNEMONICS = {"rol", "ror", "rcl", "rcr", "rorx", "rori", "extr"}
ALL_XOR = XOR_MNEMONICS | VECTOR_XOR

TABLE_WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "movsxd", "xor", "add", "sub", "and", "or",
    "rol", "ror", "shl", "shr", "sar", "imul", "inc", "dec", "xchg",
}


@dataclass
class TableUse:
    table: ConstantTable
    address: int
    instruction: Instruction
    index: bool = False


def is_zeroing_xor(insn: Instruction) -> bool:
    if insn.mnemonic not in ALL_XOR:
        return False
    ops = insn.operands
    if len(ops) >= 2 and ops[0].kind == "reg" and ops[1].kind == "reg":
        return canon_reg(ops[0].reg) == canon_reg(ops[1].reg)
    return False


def is_actual_xor(insn: Instruction) -> bool:
    if insn.mnemonic not in ALL_XOR:
        return False
    if is_zeroing_xor(insn):
        return False
    # xor reg, 0 is a no-op / compiler idiom
    if len(insn.operands) >= 2 and insn.operands[1].kind == "imm" and insn.operands[1].imm == 0:
        return False
    return True


def actual_xors(insns: Iterable[Instruction]) -> list[Instruction]:
    return [i for i in insns if is_actual_xor(i)]


def zeroing_xors(insns: Iterable[Instruction]) -> list[Instruction]:
    return [i for i in insns if is_zeroing_xor(i)]


def has_mnemonic(insns: Iterable[Instruction], mnemonics: set[str]) -> bool:
    return any(i.mnemonic in mnemonics for i in insns)


def immediate_operands(insn: Instruction) -> list[int]:
    return [o.imm for o in insn.operands if o.kind == "imm" and o.imm is not None]


def shift_events(insns: Iterable[Instruction]) -> list[tuple[Instruction, int | None, str]]:
    """Return (insn, amount, direction) for shifts/rotates with immediate amounts."""
    events: list[tuple[Instruction, int | None, str]] = []
    for insn in insns:
        if insn.mnemonic in SHIFT_MNEMONICS or insn.mnemonic in ROTATE_MNEMONICS:
            amount = None
            if len(insn.operands) >= 2 and insn.operands[1].kind == "imm" and insn.operands[1].imm is not None:
                amount = int(insn.operands[1].imm)
            events.append((insn, amount, insn.mnemonic))
    return events


def resolve_table_at(address: int, extraction: ConstantExtraction, slack: int = 0) -> ConstantTable | None:
    for table in extraction.tables:
        if table.address - slack <= address < table.address + table.size + slack:
            return table
    return None


def _state_effective_address(ref, state: FunctionDataflow | None, insn: Instruction) -> int | None:
    if ref.absolute is not None:
        return ref.absolute
    if state is None:
        return None
    # Resolve base register holding a LEA address.
    if ref.base:
        base_name = canon_reg(ref.base)
        if base_name not in {"rbp", "rsp"}:
            value = state.reg(base_name)
            if value.kind == "addr" and value.addr is not None:
                return value.addr + ref.disp
            if value.kind == "ptr" and value.base:
                base_val = state.reg(value.base)
                if base_val.kind == "addr" and base_val.addr is not None:
                    return base_val.addr + (value.offset or 0) + ref.disp
    # Address formed by base + index where both are static addresses (rare).
    return None


def table_uses_in(
    view: Disassembly,
    entry,
    flow: FunctionDataflow | None,
    extraction: ConstantExtraction,
    insns: list[Instruction] | None = None,
) -> list[TableUse]:
    uses: list[TableUse] = []
    if insns is None:
        if entry is None:
            return []
        insns = view.instructions_in_range(entry.start, entry.end)
    for insn in insns:
        state = flow.state_before(insn) if flow is not None else None
        for op in insn.operands:
            if op.kind != "mem" or op.mem is None:
                continue
            ref = op.mem
            addr = _state_effective_address(ref, state, insn)
            if addr is None:
                continue
            table = resolve_table_at(addr, extraction, slack=0)
            if table is None:
                continue
            uses.append(TableUse(table=table, address=addr, instruction=insn,
                                 index=ref.index is not None))
    # De-duplicate by (table, instruction, address).
    unique: dict[tuple[str, int, int], TableUse] = {}
    for use in uses:
        unique[(use.table.id, use.instruction.address, use.address)] = use
    return sorted(unique.values(), key=lambda u: (u.instruction.address, u.table.id))


def table_ids(uses: Iterable[TableUse]) -> list[str]:
    return sorted({u.table.id for u in uses})


def loop_insns(loop: DetectedLoop) -> list[Instruction]:
    return loop.loop.instructions


def is_small_loop_insn_for_data(insn: Instruction) -> bool:
    return not (insn.is_jump or insn.is_call or insn.is_ret)


def loop_metadata(det: DetectedLoop, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    info = det.loop_info()
    if extra:
        info.update(extra)
    return info


def safe_hex(data: bytes, limit: int | None = None) -> str:
    chunk = data[:limit] if limit else data
    return chunk.hex()


def function_name_has(entry, *tokens: str) -> bool:
    name = entry.name.lower()
    return any(token.lower() in name for token in tokens)


def loop_containing(loops: list[DetectedLoop], address: int) -> DetectedLoop | None:
    matches = [lp for lp in loops if lp.start <= address < lp.end]
    if not matches:
        return None
    return min(matches, key=lambda lp: lp.end - lp.start)


def outer_loop(loops: list[DetectedLoop], det: DetectedLoop) -> DetectedLoop | None:
    candidates = [lp for lp in loops if lp is not det and lp.start <= det.start and det.end <= lp.end]
    if not candidates:
        return None
    return min(candidates, key=lambda lp: lp.end - lp.start)


# ---------------------------------------------------------------------------
# Key / IV helpers shared by ARX, AES and RC4 classifiers

def value_address(value: Value, image) -> int | None:
    """Best-effort static address from a dataflow value (data or constant)."""
    if value.kind == "addr" and value.addr is not None:
        return value.addr
    if value.kind == "const" and value.const is not None:
        if image.is_data_address(value.const):
            return value.const
    return None


def ensure_key_table(
    extraction: ConstantExtraction,
    image,
    address: int | None,
    values: bytes,
    matched_algorithm: str,
    function: str,
    *,
    preferred_kind: str = "xor_key",
    confidence: str = "medium",
) -> ConstantTable | None:
    if not values:
        return None
    for table in extraction.tables:
        if address is not None and table.address == address and table.size == len(values):
            if table.kind in {"xor_key", "unknown"} and table.matched_algorithm in {None, "key_material", "iv_material"}:
                table.matched_algorithm = matched_algorithm
                table.kind = preferred_kind
                if confidence == "high" and table.confidence != "high":
                    table.confidence = "high"
            return table
    table = ConstantTable(
        id=f"ct_{len(extraction.tables) + 1:04d}", kind=preferred_kind, function=function,
        address=address if address is not None else 0, size=len(values),
        endianness=image.info.endianness, values=values, hex_preview=values[:32].hex(),
        matched_algorithm=matched_algorithm, diff_from_standard=None, confidence=confidence,
    )
    extraction.tables.append(table)
    return table


def key_from_callers(view: Disassembly, entry, flows: dict[int, FunctionDataflow], size: int = 16) -> tuple[int | None, bytes | None, str | None]:
    """Find a static key passed to `entry` by one of its callers.

    Returns (address, bytes, caller_function).  Only direct calls whose target
    is the function entry are considered, and only arguments already resolved
    to a data address / data-address constant by the intraprocedural tracker.
    """
    for caller in view.function_entries:
        if caller.start == entry.start:
            continue
        flow = flows.get(caller.start)
        if flow is None:
            continue
        for insn in view.instructions_in_range(caller.start, caller.end):
            if not insn.is_call:
                continue
            target = insn.call_target
            name_match = False
            if target == entry.start:
                name_match = True
            elif target is None and insn.target_name:
                from ..core.disasm_engine import normalize_symbol
                name_match = normalize_symbol(insn.target_name) == normalize_symbol(entry.name)
            if not name_match:
                continue
            args = flow.call_args(insn, 6)
            for idx, value in enumerate(args):
                addr = value_address(value, view.image)
                if addr is None:
                    continue
                raw = view.image.read_va(addr, size)
                if raw is None or len(raw) != size:
                    continue
                # Ignore obvious code pointers / zero blobs.
                if raw == b"\x00" * size:
                    continue
                return addr, raw, caller.name
    return None, None, None


def key_from_function_refs(view: Disassembly, entry, extraction: ConstantExtraction, size: int = 16) -> tuple[int | None, bytes | None, ConstantTable | None]:
    """Look for an extracted key table referenced by the algorithm function."""
    for table in extraction.tables:
        if table.kind == "xor_key" and len(table.values) >= size:
            for addr, items in extraction.refs.items():
                if table.address <= addr < table.address + table.size and any(item.function == entry.name for item in items):
                    return table.address, table.values[:size], table
    # Fall back to any referenced 16-byte data with an object symbol saying key.
    for sym in view.image.symbols:
        if sym.kind != "object" or not sym.address:
            continue
        low = sym.name.lower()
        if "key" in low and size <= (sym.size or size) and view.image.is_data_address(sym.address):
            raw = view.image.read_va(sym.address, size)
            if raw and len(raw) == size and raw != b"\x00" * size:
                table = ensure_key_table(extraction, view.image, sym.address, raw, "key_material", entry.name, confidence="medium")
                return sym.address, raw, table
    return None, None, None
