"""TEA / XTEA / XXTEA and generic ARX loop recognition."""

from __future__ import annotations

import re
from typing import Any

from ..core.dataflow import FunctionDataflow
from ..core.disasm_engine import Disassembly, Instruction
from ..core.model import ConstantTable
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction
from ..trace.loop_detect import DetectedLoop
from .base import FunctionCandidate, StepCandidate
from .common import (
    ROTATE_MNEMONICS, SHIFT_MNEMONICS, actual_xors, ensure_key_table, has_mnemonic,
    is_actual_xor, key_from_callers, key_from_function_refs, loop_metadata,
    resolve_table_at, shift_events, table_uses_in, value_address,
)


def _tea_name_hint(name: str) -> str | None:
    low = name.lower()
    if "xxtea" in low:
        return "XXTEA"
    if "xtea" in low:
        return "XTEA"
    if re.search(r"(^|[^a-z])tea([^a-z]|$)", low) or low.startswith("tea_"):
        return "TEA"
    return None


def _delta_evidence(entry, insns: list[Instruction], extraction: ConstantExtraction) -> tuple[int | None, bool, int | None]:
    """Return (delta, negated, table_address)."""
    for insn in insns:
        for imm in insn.imm_values:
            if (imm & 0xFFFFFFFF) == 0x9E3779B9:
                return 0x9E3779B9, False, insn.address
            if (imm & 0xFFFFFFFF) == 0x61C88647:
                return 0x9E3779B9, True, insn.address
    magic = extraction.magic_found.get("tea_delta")
    if magic is not None and entry.start <= magic < entry.end:
        return 0x9E3779B9, False, magic
    for table in extraction.tables:
        if table.matched_algorithm == "tea_delta":
            if entry.start <= table.address < entry.end or table.function == entry.name:
                value = int.from_bytes(table.values[:4], "little") & 0xFFFFFFFF
                if value == 0x61C88647:
                    return 0x9E3779B9, True, table.address
                return 0x9E3779B9, False, table.address
    return None, False, None


def _shift_amounts(insns: list[Instruction]) -> set[int]:
    amounts: set[int] = set()
    for _insn, amount, _direction in shift_events(insns):
        if amount is not None:
            amounts.add(amount)
    return amounts


def _choose_tea_loop(loops: list[DetectedLoop]) -> DetectedLoop | None:
    if not loops:
        return None
    scoring = []
    for lp in loops:
        shifts = _shift_amounts(lp.loop.instructions)
        score = 0
        if 4 in shifts:
            score += 2
        if 5 in shifts:
            score += 2
        if lp.iterations == 32:
            score += 4
        if lp.iterations is not None:
            score += 1
        if actual_xors(lp.loop.instructions):
            score += 1
        scoring.append((score, lp.end - lp.start, lp))
    scoring.sort(key=lambda item: (-item[0], item[1]))
    best = scoring[0][2]
    # Prefer an explicit 32-iteration loop if present.
    for _score, _size, lp in scoring:
        if lp.iterations == 32:
            return lp
    return best


def _key_read_count(insns: list[Instruction]) -> int:
    count = 0
    for insn in insns:
        if insn.dest_reg is None or insn.is_call:
            continue
        for op in insn.operands[1:]:
            if op.kind == "mem" and op.mem is not None and op.mem.index is not None:
                count += 1
                break
    return count


def classify_tea_family(
    view: Disassembly,
    entry,
    insns: list[Instruction],
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
    extraction: ConstantExtraction,
    rules: Rules,
) -> FunctionCandidate | None:
    name_hint = _tea_name_hint(entry.name)
    delta, negated, delta_addr = _delta_evidence(entry, insns, extraction)
    shift_amounts = _shift_amounts(insns)
    xors = actual_xors(insns)
    has_add = has_mnemonic(insns, {"add", "adds"})
    has_shift45 = 4 in shift_amounts and 5 in shift_amounts
    imms = {int(imm) & 0xFFFFFFFF for i in insns for imm in i.imm_values}
    xxtea_like = 52 in imms or (name_hint == "XXTEA")
    structural = delta is not None and has_shift45 and bool(xors) and has_add
    if not (structural or (name_hint and has_shift45 and bool(xors) and has_add)):
        return None
    if name_hint == "XXTEA" or (xxtea_like and name_hint):
        algorithm = "XXTEA"
    elif name_hint in {"TEA", "XTEA"}:
        algorithm = name_hint
    elif xxtea_like:
        algorithm = "XXTEA"
    else:
        loop = _choose_tea_loop(loops)
        key_reads = _key_read_count(loop.loop.instructions) if loop else 0
        # TEA reads two key words per half-round (four indexed loads per
        # round); XTEA reads one per half-round (two per round).
        algorithm = "TEA" if key_reads >= 4 else "XTEA"
        if key_reads == 0:
            algorithm = "XTEA" if loop is None else algorithm
    loop = _choose_tea_loop(loops)
    if algorithm == "XXTEA":
        rounds = None
        if loop is not None and loop.iterations is not None:
            rounds = loop.iterations
        elif "32" in entry.name:
            rounds = 32
        rounds_assumed = False
    else:
        rounds = loop.iterations if loop is not None else None
        rounds_assumed = False
        if rounds is None:
            # Fully unrolled or compiler-obscured loops: use the standard
            # count as a placeholder, but mark it as an assumption.
            rounds = 32
            rounds_assumed = True
        elif rounds != 32 and rounds > 64:
            rounds = None if rounds > 4096 else rounds

    direction = "decrypt" if "dec" in entry.name.lower() else "encrypt"
    # Key extraction: callers first, then function-local referenced key data.
    key_addr = None
    key_bytes = None
    key_source = None
    key_table: ConstantTable | None = None
    key_match = {"TEA": "tea_key", "XTEA": "xtea_key", "XXTEA": "xxtea_key"}[algorithm]
    addr, raw, caller = key_from_callers(view, entry, flows, 16)
    if raw is not None:
        key_addr, key_bytes, key_source = addr, raw, f"caller:{caller}"
    if key_bytes is None:
        addr, raw, table = key_from_function_refs(view, entry, extraction, 16)
        if raw is not None:
            key_addr, key_bytes, key_source = addr, raw, "function_ref"
            key_table = table
    if key_bytes is not None:
        key_table = ensure_key_table(
            extraction, view.image, key_addr, key_bytes, key_match, entry.name,
            confidence="high" if key_source and key_source.startswith("caller:") else "medium",
        )
    delta_table = None
    for table in extraction.tables:
        if table.matched_algorithm == "tea_delta":
            delta_table = table
            break

    variant_parts: list[str] = []
    if rounds is not None and rounds != 32 and algorithm != "XXTEA":
        variant_parts.append("reduced_rounds" if rounds < 32 else "modified_rounds")
    if negated or (delta is not None and delta != 0x9E3779B9):
        variant_parts.append("modified_delta")
    if rounds_assumed:
        variant_parts.append("rounds_assumed")
    if algorithm == "XXTEA" and rounds is None:
        variant_parts.append("variable_rounds")
    variant = "+".join(variant_parts) if variant_parts else None

    notes: list[str] = []
    if rounds_assumed:
        notes.append("未定位到轮循环，轮数按 32 推测，请确认")
    if loop is not None and loop.iterations is None and algorithm != "XXTEA":
        notes.append("循环次数运行时确定，请确认")
    if key_bytes is None:
        notes.append("密钥未从静态常量/调用参数提取，代码骨架保留 {KEY} 占位")
    if key_source:
        notes.append(f"密钥来源：{key_source}")
    notes.append("TEA 系算法为 ARX/Feistel 结构；已按指纹匹配整体生成骨架，请核对轮函数细节")
    if algorithm == "XXTEA":
        notes.append("XXTEA 轮数 = 6 + 52/n，n 为块内 32 位字数；n 运行时可变")
    if not name_hint:
        notes.append("算法名由常量与指令结构推断（delta + 移位 4/5 + 异或/加法）")

    loop_info = loop_metadata(loop) if loop else None
    if loop_info is not None:
        loop_info["rounds"] = rounds
    step_addr = loop.header if loop is not None else (delta_addr or entry.start)
    key_preview = key_bytes.hex() if key_bytes else "{KEY}"
    op = f"{algorithm} {direction}，{rounds if rounds is not None else '6+52/n'} 轮，delta=0x9e3779b9"
    summary = f"块输入 XOR/ADD/移位轮函数；KEY={key_preview[:32]}{'…' if len(key_preview) > 32 else ''}"
    meta: dict[str, Any] = {
        "algorithm": algorithm, "rounds": rounds, "rounds_assumed": rounds_assumed,
        "delta": 0x9E3779B9, "delta_negated": negated, "direction": direction,
        "key_bytes": key_bytes.hex() if key_bytes else None,
        "key_address": key_addr, "key_source": key_source,
        "key_table_id": key_table.id if key_table else None,
        "delta_table_id": delta_table.id if delta_table else None,
        "loop_header": loop.header if loop else None,
        "shifts": sorted(shift_amounts), "name_hint": name_hint,
        "delta_evidence": delta_addr,
    }
    tables = [t.id for t in (key_table, delta_table) if t is not None]
    step = StepCandidate(
        function=entry.name, function_start=entry.start, address=step_addr,
        kind="feistel_round", operation=op, operand_summary=summary,
        operand_address=(key_table.address if key_table else (delta_addr or None)),
        loop_info=loop_info,
        confidence="high" if (delta is not None and loop is not None and loop.iterations is not None) else ("medium" if delta is not None else "low"),
        notes="；".join(notes), algorithm=algorithm, variant=variant, invertible="yes",
        tables=tables, metadata=meta,
    )
    evidence = [
        f"name_hint={name_hint}", f"delta={hex(delta) if delta else None}",
        f"negated_delta={negated}", f"shifts={sorted(shift_amounts)}",
        f"xors={len(xors)}", f"add={has_add}", f"key_source={key_source}",
        f"key_reads={_key_read_count(loop.loop.instructions) if loop else 0}",
    ]
    return FunctionCandidate(
        function=entry.name, start=entry.start, end=entry.end, steps=[step],
        algorithm=algorithm, variant=variant,
        confidence=step.confidence, invertible="yes", evidence=evidence,
        notes=notes[0] if notes else "", tables=tables, priority=21 if algorithm != "TEA" else 20,
        consumed_loops={lp.header for lp in loops}, metadata=meta, kind="algorithm",
    )


def detect_generic_arx(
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
        insns = det.loop.instructions
        if any(i.is_call for i in insns):
            continue
        xors = actual_xors(insns)
        if not xors:
            continue
        has_arith = has_mnemonic(insns, {"add", "adds", "sub", "subs"})
        shifts = [i for i in insns if i.mnemonic in SHIFT_MNEMONICS or i.mnemonic in ROTATE_MNEMONICS]
        if not (has_arith and shifts):
            continue
        uses = table_uses_in(view, None, flows.get(det.function_start), extraction, insns)
        if uses:
            # S-box / permutation / key table loops are handled elsewhere; an
            # unknown table use makes an ARX claim unsafe.
            continue
        if det.data_unit not in {None, 1, 2, 4, 8}:
            continue
        rotates = [i for i in shifts if i.mnemonic in ROTATE_MNEMONICS]
        invertible = "yes" if rotates and not any(i.mnemonic in {"shl", "shr", "sal", "sar"} for i in shifts) else "partial"
        # Guard against trivial stack-index arithmetic loops.
        data_mem_writes = 0
        for insn in insns:
            if insn.dest_mem is not None and insn.operands[0].kind == "mem":
                ref = insn.operands[0].mem
                if ref.index is not None or (ref.base or "").lower() not in {"rbp", "rsp"}:
                    data_mem_writes += 1
        if data_mem_writes == 0:
            continue
        conf = "medium" if det.iterations is not None else "low"
        notes = []
        if det.iterations is None:
            notes.append("循环次数运行时确定，请确认")
        notes.append("ARX 结构：加/减 + 异或 + 移位/旋转；轮顺序与常量需人工确认")
        operation = f"ARX loop: add/sub + xor + {'rotate' if rotates else 'shift'} ({det.iterations if det.iterations is not None else 'runtime'} rounds)"
        summary = f"lib 风格 ARX 轮函数（data_unit={det.data_unit or '?'}），正/逆运算需确认每轮顺序"
        meta = {
            "algorithm": "ARX", "rounds": det.iterations, "rotates": len(rotates),
            "shifts": len(shifts), "unit": det.data_unit, "loop_header": det.header,
            "invertible_hint": invertible,
        }
        step = StepCandidate(
            function=det.function, function_start=det.function_start, address=det.header,
            kind="arx", operation=operation, operand_summary=summary, operand_address=None,
            loop_info=loop_metadata(det), confidence=conf, notes="；".join(notes),
            algorithm="ARX", variant=None, invertible=invertible, tables=[], metadata=meta,
        )
        candidates.append(FunctionCandidate(
            function=det.function, start=det.function_start, end=det.function_start + 1,
            steps=[step], algorithm="ARX", variant=None, confidence=conf, invertible=invertible,
            evidence=[f"loop {det.header:#x}", f"xors={len(xors)}", f"shifts={len(shifts)}"],
            notes=notes[0] if notes else "", tables=[], priority=90,
            consumed_loops={det.header}, metadata=meta, kind="algorithm",
        ))
        consumed.add((det.function_start, det.header))
    return candidates

