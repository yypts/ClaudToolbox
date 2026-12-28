"""Generic Feistel round-structure detection.

Recognised shape: a round loop containing a two-half exchange/update and an
XOR, usually with a call to an F function.  This is a structural fingerprint,
not a proof; the generated inverse skeleton therefore keeps round-key and F
details as explicit assumptions / placeholders.
"""

from __future__ import annotations

from typing import Any

from ..core.dataflow import FunctionDataflow
from ..core.disasm_engine import Disassembly, Instruction
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction
from ..trace.loop_detect import DetectedLoop
from .base import FunctionCandidate, StepCandidate
from .common import (
    ROTATE_MNEMONICS, SHIFT_MNEMONICS, actual_xors, has_mnemonic, loop_metadata,
    table_uses_in,
)

_LIBC_NOISE = {
    "printf", "puts", "putchar", "fprintf", "sprintf", "snprintf", "strlen", "strnlen",
    "memcpy", "memmove", "memset", "memcmp", "strcmp", "strncmp", "malloc", "calloc",
    "free", "realloc", "exit", "abort", "fgets", "fread", "read", "scanf",
}


def _resolve_call_name(view: Disassembly, insn: Instruction) -> str | None:
    if insn.target_name:
        return insn.target_name
    _target, name, _indirect = view.call_info(insn)
    return name


def detect_feistel(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
    consumed: set[tuple[int, int]],
) -> list[FunctionCandidate]:
    candidates: list[FunctionCandidate] = []
    for det in loops:
        if (det.function_start, det.header) in consumed:
            continue
        entry = view.function_at(det.header)
        if entry is None:
            continue
        insns = det.loop.instructions
        xors = actual_xors(insns)
        if not xors:
            continue
        name_hint = "feistel" in entry.name.lower()
        calls = [i for i in insns if i.is_call]
        f_calls = []
        for call in calls:
            fname = _resolve_call_name(view, call)
            if fname and fname.lower() not in _LIBC_NOISE:
                f_calls.append((call, fname))
        shifts = [i for i in insns if i.mnemonic in SHIFT_MNEMONICS or i.mnemonic in ROTATE_MNEMONICS]
        data_writes = 0
        for insn in insns:
            if insn.dest_mem is not None and insn.operands[0].kind == "mem":
                # Count stores even to stack locals: scalar Feistel
                # implementations keep L/R in [rbp-x] slots at -O0.  Loop
                # counter increments (add/sub) are bookkeeping, not stores.
                if insn.mnemonic in {"mov", "movzx", "movsx", "movsxd", "xchg", "stosb", "stosd", "stosq", "movups", "movdqu", "movaps", "movdqa"}:
                    data_writes += 1
        has_call = bool(f_calls)
        structural = False
        if has_call and data_writes >= 1 and len(xors) >= 1:
            structural = True
        if name_hint and data_writes >= 1 and (has_call or len(xors) >= 1):
            structural = True
        if len(xors) >= 2 and data_writes >= 2 and shifts and not has_call:
            structural = True
        if not structural:
            continue
        uses = table_uses_in(view, entry, flows.get(entry.start), extraction, insns)
        key_tables = [u.table for u in uses if u.table.kind in {"xor_key", "unknown", "round_const"}]
        rounds = det.iterations
        conf = "low"
        if rounds is not None:
            conf = "high" if (has_call or name_hint) else "medium"
        elif name_hint:
            conf = "low"
        f_function = f_calls[0][1] if f_calls else None
        f_address = f_calls[0][0].address if f_calls else None
        notes = []
        if rounds is None:
            notes.append("循环次数运行时确定，请确认")
        notes.append("Feistel 为结构识别：F 函数、轮密钥顺序与两半交换方向需按反汇编确认")
        if f_function:
            notes.append(f"轮内调用 F 候选：{f_function}")
        else:
            notes.append("未在轮循环内直接看到对 F 函数的调用（可能已内联），F 函数保留占位")
        operation = f"Feistel round: swap halves + F + XOR ({rounds if rounds is not None else 'runtime'} rounds)"
        summary = f"L/R 两半交换，R' = L XOR F(R, round_key)（F={f_function or '{F_FUNCTION}'}）"
        tables = list(dict.fromkeys(t.id for t in key_tables))
        meta: dict[str, Any] = {
            "rounds": rounds, "f_function": f_function, "f_address": f_address,
            "loop_header": det.header, "has_call": has_call, "name_hint": name_hint,
            "xors": len(xors), "data_writes": data_writes, "table_ids": tables,
            "key_blocks": 2,
        }
        step = StepCandidate(
            function=entry.name, function_start=entry.start, address=det.header,
            kind="feistel_round", operation=operation, operand_summary=summary,
            operand_address=(key_tables[0].address if key_tables else f_address),
            loop_info=loop_metadata(det), confidence=conf, notes="；".join(notes),
            algorithm="Feistel", variant=None, invertible="yes", tables=tables, metadata=meta,
        )
        candidates.append(FunctionCandidate(
            function=entry.name, start=entry.start, end=entry.end, steps=[step],
            algorithm="Feistel", variant=None, confidence=conf, invertible="yes",
            evidence=[f"loop={det.header:#x}", f"rounds={rounds}", f"calls={[c[1] for c in f_calls]}",
                      f"xors={len(xors)}", f"data_writes={data_writes}", f"call={has_call}", f"name_hint={name_hint}"],
            notes=notes[0] if notes else "", tables=tables, priority=80,
            consumed_loops={det.header}, metadata=meta, kind="algorithm",
        ))
        consumed.add((det.function_start, det.header))
    return candidates
