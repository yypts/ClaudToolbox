"""S-box substitution and permutation loop recognition."""

from __future__ import annotations

from typing import Any

from ..core.dataflow import FunctionDataflow
from ..core.disasm_engine import Disassembly, Instruction
from ..core.model import ConstantTable
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction
from ..trace.loop_detect import DetectedLoop
from .base import StepCandidate
from .common import (
    ROTATE_MNEMONICS, actual_xors, has_mnemonic, is_actual_xor, loop_metadata,
    table_uses_in,
)


def _is_table_lookup(insn: Instruction) -> bool:
    if insn.dest_reg is None:
        return False
    for op in insn.operands[1:]:
        if op.kind == "mem" and op.mem is not None:
            return True
    return False


def _count_buffer_stores(insns: list[Instruction]) -> int:
    count = 0
    for insn in insns:
        if insn.dest_mem is not None and insn.operands[0].kind == "mem":
            # Stores to a stack scalar are usually loop counters; stores with
            # an index register or non-rbp base are buffer writes.
            ref = insn.operands[0].mem
            if ref.index is not None or (ref.base or "").lower() not in {"rbp", "rsp"}:
                count += 1
    return count


def _is_bijection(table: ConstantTable) -> bool:
    if table.size < 256:
        return False
    values = table.values[:256]
    return len(set(values)) == 256 and sorted(values) == list(range(256))


def _table_label(table: ConstantTable) -> str:
    if table.matched_algorithm:
        return table.matched_algorithm
    return f"custom/{table.kind}"


def classify_sbox_loop(
    view: Disassembly,
    entry,
    det: DetectedLoop,
    flow: FunctionDataflow | None,
    extraction: ConstantExtraction,
    rules: Rules,
) -> StepCandidate | None:
    insns = det.loop.instructions
    if has_mnemonic(insns, ROTATE_MNEMONICS) or any(i.mnemonic in {"imul", "mul"} for i in insns):
        return None
    if actual_xors(insns):
        # Combined S-box + XOR loops are left to ARX/Feistel/AES classifiers
        # unless a specific algorithm was already identified.
        return None
    uses = table_uses_in(view, entry, flow, extraction, insns)
    sbox_tables = [u.table for u in uses if u.table.kind in {"sbox", "inv_sbox"}]
    if not sbox_tables:
        return None
    lookups = [u for u in uses if u.table in sbox_tables and _is_table_lookup(u.instruction)]
    if not lookups:
        return None
    stores = _count_buffer_stores(insns)
    if stores == 0:
        return None
    # If the same loop also contains a clearly separate table lookup for
    # something else, keep the most-used S-box table only.
    rank: dict[str, int] = {}
    for u in lookups:
        rank[u.table.id] = rank.get(u.table.id, 0) + 1
    table = max(sbox_tables, key=lambda t: rank.get(t.id, 0))
    lookup_insn = next(u.instruction for u in lookups if u.table.id == table.id)
    conf = det.confidence if det.iterations is not None else "low"
    if table.confidence != "high":
        conf = "medium" if conf == "high" else "low"
    notes = []
    if det.iterations is None:
        notes.append("循环次数运行时确定，请确认")
    if table.diff_from_standard:
        notes.append(f"表为变体：{table.diff_from_standard}")
    if table.matched_algorithm is None:
        notes.append("自定义/未知 S-Box，逆表与边界行为需人工确认")
    invertible = "yes" if _is_bijection(table) else "partial"
    if table.kind == "inv_sbox":
        operation = f"inverse S-box lookup using {_table_label(table)}"
        summary = f"buf[i] = inv_table[buf[i]]（{table.id}）"
    else:
        operation = f"sbox lookup using {_table_label(table)}"
        summary = f"buf[i] = sbox[buf[i]]（{table.id}）"
    meta = {
        "table_id": table.id, "table_kind": table.kind, "matched_algorithm": table.matched_algorithm,
        "loop_header": det.header, "loop_start": det.loop_start, "loop_end": det.loop_end,
        "lookup_address": lookup_insn.address, "unit": det.data_unit or 1,
    }
    return StepCandidate(
        function=entry.name, function_start=entry.start, address=det.header,
        kind="sbox", operation=operation, operand_summary=summary,
        operand_address=table.address, loop_info=loop_metadata(det), confidence=conf,
        notes="；".join(notes), algorithm=None, variant=None, invertible=invertible,
        tables=[table.id], metadata=meta,
    )


def classify_permute_loop(
    view: Disassembly,
    entry,
    det: DetectedLoop,
    flow: FunctionDataflow | None,
    extraction: ConstantExtraction,
    rules: Rules,
) -> StepCandidate | None:
    insns = det.loop.instructions
    if has_mnemonic(insns, ROTATE_MNEMONICS) or any(i.mnemonic in {"imul", "mul"} for i in insns):
        return None
    uses = table_uses_in(view, entry, flow, extraction, insns)
    if any(u.table.kind in {"sbox", "inv_sbox", "base64_table", "crc_table"} for u in uses):
        return None
    perm_tables = [u.table for u in uses if u.table.kind == "permutation"]
    if not perm_tables:
        return None
    lookups = [u for u in uses if u.table.kind == "permutation" and _is_table_lookup(u.instruction)]
    if not lookups:
        return None
    table = max(perm_tables, key=lambda t: sum(1 for u in lookups if u.table.id == t.id))
    counts = sum(1 for u in lookups if u.table.id == table.id)
    if _count_buffer_stores(insns) == 0:
        return None
    valid_perm = False
    if table.values:
        vals = list(table.values)
        if len(set(vals)) == len(vals):
            valid_perm = sorted(vals) == list(range(len(vals))) or sorted(vals) == list(range(1, len(vals) + 1))
    conf = det.confidence if det.iterations is not None else "low"
    if table.confidence != "high":
        conf = "medium" if conf == "high" else "low"
    notes = []
    if det.iterations is None:
        notes.append("循环次数运行时确定，请确认")
    if not valid_perm:
        notes.append("表值不是完整置换（可能为 16 字节半字节置换或截断表），可逆性需人工确认")
    operation = f"permute bytes via table {table.id} (out[perm[i]] = in[i] / out[i] = in[perm[i]])"
    summary = f"按 {table.id} 重排字节（方向需结合读写顺序确认）"
    meta = {
        "table_id": table.id, "loop_header": det.header, "loop_start": det.loop_start,
        "loop_end": det.loop_end, "lookup_address": lookups[0].instruction.address,
        "unit": det.data_unit or 1, "valid_permutation": valid_perm, "lookup_count": counts,
    }
    return StepCandidate(
        function=entry.name, function_start=entry.start, address=det.header,
        kind="permute", operation=operation, operand_summary=summary,
        operand_address=table.address, loop_info=loop_metadata(det), confidence=conf,
        notes="；".join(notes), algorithm=None, variant=None,
        invertible="yes" if valid_perm else "partial", tables=[table.id], metadata=meta,
    )
