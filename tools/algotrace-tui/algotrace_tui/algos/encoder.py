"""Base64 / hex / hash / CRC transform recognition."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..core.dataflow import FunctionDataflow
from ..core.disasm_engine import Disassembly
from ..core.model import ConstantTable
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction
from ..trace.loop_detect import DetectedLoop
from .base import FunctionCandidate, StepCandidate, min_confidence
from .common import loop_metadata


def _functions_for_table(view: Disassembly, extraction: ConstantExtraction, table: ConstantTable) -> list:
    names: list[str] = []
    for addr, items in extraction.refs.items():
        if table.address <= addr < table.address + table.size:
            for item in items:
                if item.function not in names:
                    names.append(item.function)
    result = []
    for entry in view.function_entries:
        if entry.name in names:
            result.append(entry)
    return result


def _name_matching_entries(view: Disassembly, *tokens: str) -> list:
    tokens = tuple(t.lower() for t in tokens)
    return [e for e in view.function_entries if any(t in e.name.lower() for t in tokens)]


def _base64_loop(view: Disassembly, entry, loops: list[DetectedLoop]) -> DetectedLoop | None:
    f_loops = [lp for lp in loops if lp.function_start == entry.start]
    if not f_loops:
        return None
    # Prefer a loop containing 0x3f/0x3e masks or shifts by 2/4/6.
    best = None
    best_score = -1
    for lp in f_loops:
        score = 0
        for insn in lp.loop.instructions:
            imms = [int(o.imm) for o in insn.operands if o.kind == "imm" and o.imm is not None]
            if any(v in {0x3F, 0xFC, 0xF0, 0xC0, 0x30, 0x0F} for v in imms):
                score += 1
            if insn.mnemonic in {"shr", "shl", "sal", "sar"} and any(v in {2, 4, 6} for v in imms):
                score += 1
            if insn.mnemonic in {"and", "or"}:
                score += 1
        if score > best_score:
            best, best_score = lp, score
    return best


def detect_base64(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    flows: dict[int, FunctionDataflow],
    loops: list[DetectedLoop],
) -> tuple[list[FunctionCandidate], list[str]]:
    logs: list[str] = []
    candidates: list[FunctionCandidate] = []
    tables = [t for t in extraction.tables if t.kind == "base64_table"]
    if not tables:
        return candidates, logs
    for table in tables:
        entries = _functions_for_table(view, extraction, table)
        names = {e.name for e in entries}
        for e in _name_matching_entries(view, "base64", "b64"):
            if e.name not in names:
                entries.append(e)
                names.add(e.name)
        if not entries:
            logs.append(f"找到 Base64 表 {table.id}（{table.address:#x}），但未定位到引用它的函数；无法生成链步骤")
            continue
        for entry in entries:
            f_loops = [lp for lp in loops if lp.function_start == entry.start]
            loop = _base64_loop(view, entry, loops)
            f_insns = view.instructions_in_range(entry.start, entry.end)
            has_mask = any(
                any(o.kind == "imm" and o.imm in {0x3F, 0xC0} for o in i.operands)
                for i in f_insns
            )
            has_shift = any(i.mnemonic in {"shr", "shl", "sal", "sar"} and any(o.kind == "imm" and o.imm in {2, 4, 6} for o in i.operands) for i in f_insns)
            name_hint = any(tok in entry.name.lower() for tok in ("base64", "b64"))
            referenced = bool(_functions_for_table(view, extraction, table))
            modified = table.diff_from_standard is not None
            if referenced and (has_mask or has_shift or name_hint):
                conf = "high"
            elif referenced or name_hint:
                conf = "medium"
            else:
                conf = "low"
            if not referenced and not name_hint:
                # Pattern-only guesses are too weak for a chain step.
                continue
            low_name = entry.name.lower()
            direction = "decode" if ("dec" in low_name and "enc" not in low_name) else "encode"
            if name_hint and "encode" in low_name:
                direction = "encode"
            variant = "modified_table" if modified else None
            diff_note = table.diff_from_standard or "与标准表一致"
            if direction == "encode":
                operation = f"Base64 encode using 64-byte alphabet ({'custom table' if modified else 'standard table'})"
                summary = "3 字节一组 → 4 个 6-bit 索引 → 查表输出 ASCII（含 padding 策略）"
            else:
                operation = f"Base64 decode using 64-byte alphabet ({'custom table' if modified else 'standard table'})"
                summary = "4 个 ASCII 字符 → 6-bit 索引 → 逆表解码 3 字节（含 padding 策略）"
            addr = loop.header if loop else (f_insns[0].address if f_insns else entry.start)
            meta = {
                "table_id": table.id,
                "table_address": table.address,
                "table_values": table.values.hex(),
                "direction": direction,
                "modified": modified,
                "diff": table.diff_from_standard,
                "variant": variant,
                "has_mask": has_mask,
                "has_shift": has_shift,
                "name_hint": name_hint,
                "loop_header": loop.header if loop else None,
            }
            step = StepCandidate(
                function=entry.name, function_start=entry.start, address=addr,
                kind="encode", operation=operation, operand_summary=summary,
                operand_address=table.address, loop_info=loop_metadata(loop) if loop else None,
                confidence=conf, notes=diff_note, algorithm="base64", variant=variant,
                invertible="yes", tables=[table.id], metadata=meta,
            )
            candidates.append(FunctionCandidate(
                function=entry.name, start=entry.start, end=entry.end, steps=[step],
                algorithm="base64", variant=variant, confidence=conf, invertible="yes",
                evidence=[f"table {table.id} ({table.kind}) referenced", f"name_hint={name_hint}", f"mask={has_mask}", f"shift={has_shift}"],
                notes=f"Base64 字母表：{diff_note}",
                tables=[table.id], priority=60, consumed_loops={lp.header for lp in f_loops}, metadata=meta,
            ))
    return candidates, logs


_HASH_RULES = [
    {
        "algorithm": "MD5", "names": ("md5",), "tables": ("md5_t", "md5_iv"),
        "operation": "MD5 compression rounds (T constants + IV, non-invertible)",
        "summary": "输入消息 → 4×32-bit 寄存器压缩 → 128-bit 摘要",
    },
    {
        "algorithm": "SHA256", "names": ("sha256", "sha_256", "sha-256"), "tables": ("sha256_k", "sha256_iv"),
        "operation": "SHA-256 compression rounds (K constants + IV, non-invertible)",
        "summary": "输入消息 → 8×32-bit 状态压缩 → 256-bit 摘要",
    },
    {
        "algorithm": "SHA1", "names": ("sha1", "sha_1", "sha-1"), "tables": ("sha1_k", "sha1_iv"),
        "operation": "SHA-1 compression rounds (K constants + IV, non-invertible)",
        "summary": "输入消息 → 5×32-bit 状态压缩 → 160-bit 摘要",
    },
    {
        "algorithm": "CRC32", "names": ("crc32", "crc_32", "crc"), "tables": ("crc32_ieee", "crc32_modified"),
        "operation": "CRC32 checksum (table-driven byte loop, non-invertible)",
        "summary": "输入字节流 → 32-bit CRC 校验值",
    },
]


def detect_hashes(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    flows: dict[int, FunctionDataflow],
    loops: list[DetectedLoop],
) -> tuple[list[FunctionCandidate], list[str]]:
    candidates: list[FunctionCandidate] = []
    logs: list[str] = []
    proc: set[int] = set()
    magic_crc = extraction.magic_found.get("crc32_poly") is not None
    for spec in _HASH_RULES:
        algo = spec["algorithm"]
        matched_tables: list[ConstantTable] = []
        for table in extraction.tables:
            m = (table.matched_algorithm or "").lower()
            if m in {x.lower() for x in spec["tables"]} or (algo == "CRC32" and m.startswith("crc32")):
                matched_tables.append(table)
        # IV-only references are weak evidence (a target/constant can share
        # bytes with an IV); primary K/T/CRC tables or a name hint are needed
        # before a function becomes an algorithm candidate.
        primary_aliases = {str(spec["tables"][0]).lower()}
        if algo == "CRC32":
            primary_aliases = {str(x).lower() for x in spec["tables"]}
        entries = []
        for table in matched_tables:
            if (table.matched_algorithm or "").lower() not in primary_aliases:
                continue
            for e in _functions_for_table(view, extraction, table):
                if e.start not in [x.start for x in entries]:
                    entries.append(e)
        for e in _name_matching_entries(view, *spec["names"]):
            if e.start not in [x.start for x in entries]:
                entries.append(e)
        if algo == "CRC32" and magic_crc:
            poly = extraction.magic_found.get("crc32_poly")
            for e in view.function_entries:
                if e.start <= poly < e.end and e.start not in [x.start for x in entries]:
                    entries.append(e)
        if not entries:
            continue
        for entry in entries:
            if entry.start in proc:
                continue
            f_insns = view.instructions_in_range(entry.start, entry.end)
            name_hint = any(tok in entry.name.lower() for tok in spec["names"])
            # Require table reference or a clear name/magic hint; do not
            # classify every large function that happens to have loops.
            ref_tables = [t for t in matched_tables if entry in _functions_for_table(view, extraction, t)]
            magic_here = bool(
                algo == "CRC32" and any(
                    any((imm & 0xFFFFFFFF) == 0xEDB88320 for imm in i.imm_values) for i in f_insns
                )
            )
            if not ref_tables and not name_hint and not magic_here:
                continue
            f_loops = [lp for lp in loops if lp.function_start == entry.start]
            loop = min(f_loops, key=lambda lp: (lp.end - lp.start)) if f_loops else None
            conf = "high" if (ref_tables or magic_here) and (name_hint or matched_tables) else "medium"
            if not ref_tables and not magic_here:
                conf = "medium" if name_hint else "low"
            if algo == "CRC32" and name_hint and (ref_tables or magic_here):
                conf = "high"
            addr = loop.header if loop else (f_insns[0].address if f_insns else entry.start)
            variant = "modified_poly_table" if any(t.matched_algorithm == "crc32_modified" for t in ref_tables) else None
            meta = {
                "algorithm": algo,
                "table_ids": [t.id for t in matched_tables],
                "name_hint": name_hint,
                "magic_crc_poly": magic_here or magic_crc,
                "loop_header": loop.header if loop else None,
            }
            step = StepCandidate(
                function=entry.name, function_start=entry.start, address=addr,
                kind="hash", operation=spec["operation"], operand_summary=spec["summary"],
                operand_address=(matched_tables[0].address if matched_tables else (extraction.magic_found.get("crc32_poly") if algo == "CRC32" else None)),
                loop_info=loop_metadata(loop) if loop else None, confidence=conf,
                notes="哈希/校验算法不可逆；如需还原输入需字典/爆破/碰撞（本工具不自动执行）",
                algorithm=algo, variant=variant, invertible="no", tables=[t.id for t in matched_tables],
                metadata=meta,
            )
            candidates.append(FunctionCandidate(
                function=entry.name, start=entry.start, end=entry.end, steps=[step],
                algorithm=algo, variant=variant, confidence=conf, invertible="no",
                evidence=[f"tables={[t.id for t in ref_tables]}", f"name_hint={name_hint}", f"magic={magic_here}"],
                notes=f"{algo} 指纹；不可逆", tables=[t.id for t in matched_tables],
                priority={"CRC32": 70, "MD5": 71, "SHA1": 72, "SHA256": 73}[algo],
                consumed_loops={lp.header for lp in f_loops}, metadata=meta,
            ))
            proc.add(entry.start)
    return candidates, logs
