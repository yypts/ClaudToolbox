"""Algorithm fingerprint orchestration.

This module is the only place that combines the loop-level classifiers into
function-level candidates.  Fingerprints are heuristic pattern matches over
constants, mnemonics and loop shapes; every hit carries evidence and a
confidence.  No target code is executed and no symbolic solver is invoked.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from ..core.dataflow import FunctionDataflow, Value, canon_reg
from ..core.disasm_engine import Disassembly, Instruction, normalize_symbol
from ..core.model import AlgorithmMatch, ConstantTable
from ..core.rules import Rules
from ..trace.const_table import ConstantExtraction
from ..trace.loop_detect import DetectedLoop
from .base import Classification, FunctionCandidate, StepCandidate, combine_invertible, confidence_rank, min_confidence
from .common import (
    ROTATE_MNEMONICS, SHIFT_MNEMONICS, actual_xors, ensure_key_table, has_mnemonic,
    is_actual_xor, key_from_callers, key_from_function_refs, loop_metadata,
    resolve_table_at, shift_events, table_ids, table_uses_in, value_address,
)
from .encoder import detect_base64, detect_hashes
from .feistel import detect_feistel
from .arx import classify_tea_family, detect_generic_arx
from .sbox import classify_permute_loop, classify_sbox_loop
from .xor_loop import classify_straight_line_xor, classify_xor_loop

_RULES: Rules | None = None


def register_rules(rules: Rules) -> None:
    global _RULES
    _RULES = rules


def _rules(rules: Rules | None) -> Rules:
    return rules or _RULES  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# shared helpers

def _entry_for_name(view: Disassembly, name: str):
    for entry in view.function_entries:
        if entry.name == name:
            return entry
    return None


def _functions_referencing_tables(
    view: Disassembly,
    extraction: ConstantExtraction,
    tables: list[ConstantTable],
) -> list:
    ranges = [(t.address, t.address + t.size) for t in tables]
    names: list[str] = []
    if ranges:
        for addr, items in extraction.refs.items():
            if any(lo <= addr < hi for lo, hi in ranges):
                for item in items:
                    if item.function not in names:
                        names.append(item.function)
    result = []
    for entry in view.function_entries:
        if entry.name in names:
            result.append(entry)
    return result


_AES_CALL_TOKENS = (
    "aes", "cipher", "subbytes", "sub_bytes", "shiftrows", "shift_rows", "mixcolumns",
    "mix_columns", "addroundkey", "add_round_key", "keyexpansion", "key_expansion",
    "subword", "rotword", "xtime", "xorwithiv", "xor_with_iv", "invsub", "invshift",
    "invmix", "ecb", "cbc",
)


_AES_HELPER_TOKENS = (
    "subbytes", "sub_bytes", "shiftrows", "shift_rows", "mixcolumns", "mix_columns",
    "addroundkey", "add_round_key", "xtime", "gmul", "keyexpansion", "key_expansion",
    "subword", "sub_word", "rotword", "rot_word", "rcon", "xorwithiv", "xor_with_iv",
    "invsub", "invshift", "invmix", "getsbox", "get_sbox",
)


def is_aes_helper_name(name: str) -> bool:
    low = (name or "").lower()
    return any(tok in low for tok in _AES_HELPER_TOKENS)


def _callee_names(view: Disassembly, entry) -> list[str]:
    names: list[str] = []
    for insn in view.instructions_in_range(entry.start, entry.end):
        if not insn.is_call:
            continue
        name = insn.target_name
        if not name:
            _target, name, _indirect = view.call_info(insn)
        if name:
            names.append(name.lower())
    return names


def _caller_calls(view: Disassembly, target_entry, flows: dict[int, FunctionDataflow]):
    for caller in view.function_entries:
        if caller.start == target_entry.start:
            continue
        flow = flows.get(caller.start)
        if flow is None:
            continue
        for insn in view.instructions_in_range(caller.start, caller.end):
            if not insn.is_call:
                continue
            match = False
            if insn.call_target == target_entry.start:
                match = True
            elif insn.call_target is None and insn.target_name:
                match = normalize_symbol(insn.target_name) == normalize_symbol(target_entry.name)
            if match:
                yield caller, flow, insn


def _read_material(image, addr: int, default_size: int, allowed_sizes: tuple[int, ...]) -> tuple[bytes | None, int]:
    sym = image.object_symbol_near(addr, window=16)
    size = default_size
    if sym and sym.size in allowed_sizes:
        size = sym.size
    raw = image.read_va(addr, size)
    if raw is None or len(raw) != size:
        return None, size
    return raw, size


def _collect_material(
    view: Disassembly,
    entry,
    flows: dict[int, FunctionDataflow],
    extraction: ConstantExtraction,
    *,
    want_iv: bool,
    key_sizes: tuple[int, ...] = (16, 24, 32),
    algorithm_prefix: str = "aes",
) -> dict[str, Any]:
    """Extract key/IV bytes from call arguments or referenced key/iv tables."""
    result: dict[str, Any] = {
        "key": None, "key_address": None, "key_table": None, "key_source": None,
        "iv": None, "iv_address": None, "iv_table": None, "iv_source": None,
    }
    # 1) Caller arguments: prefer symbol-name hints, then positional order.
    call_material: list[tuple[str, int, bytes, int]] = []
    for caller, flow, insn in _caller_calls(view, entry, flows):
        args = flow.call_args(insn, 8)
        for idx, value in enumerate(args):
            addr = value_address(value, view.image)
            if addr is None:
                continue
            if not view.image.is_data_address(addr):
                continue
            sym = view.image.object_symbol_near(addr, window=16)
            low = sym.name.lower() if sym else ""
            raw, size = _read_material(view.image, addr, 16, key_sizes)
            if raw is None:
                continue
            tag = "iv" if "iv" in low else ("key" if "key" in low or "mk" in low else "")
            call_material.append((tag, addr, raw, idx))
    used_iv = False
    for tag, addr, raw, _idx in call_material:
        if tag == "iv" and want_iv and result["iv"] is None:
            result["iv"], result["iv_address"], result["iv_source"] = raw[:16], addr, "caller_arg"
            used_iv = True
        elif tag == "key" and result["key"] is None:
            result["key"], result["key_address"], result["key_source"] = raw, addr, "caller_arg"
    if result["key"] is None:
        for tag, addr, raw, _idx in call_material:
            if tag == "iv" and not used_iv:
                continue
            result["key"], result["key_address"], result["key_source"] = raw, addr, "caller_arg"
            break
    if want_iv and result["iv"] is None:
        for tag, addr, raw, _idx in call_material:
            if addr == result["key_address"]:
                continue
            result["iv"], result["iv_address"], result["iv_source"] = raw[:16], addr, "caller_arg"
            break
    # 2) Tables referenced directly by the function itself.
    uses = table_uses_in(view, entry, flows.get(entry.start), extraction)
    for use in uses:
        t = use.table
        low = (t.function + " " + (t.matched_algorithm or "")).lower()
        if t.kind == "xor_key" or t.matched_algorithm in {"key_material", "iv_material"}:
            if "iv" in low and want_iv and result["iv"] is None:
                result["iv"], result["iv_address"], result["iv_table"], result["iv_source"] = t.values[:16], t.address, t, "function_ref"
            elif result["key"] is None and len(t.values) in key_sizes:
                result["key"], result["key_address"], result["key_table"], result["key_source"] = t.values, t.address, t, "function_ref"
    if result["key"] is None and result["key_source"] is None:
        addr, raw, table = key_from_function_refs(view, entry, extraction, 16)
        if raw is not None:
            result["key"], result["key_address"], result["key_table"], result["key_source"] = raw, addr, table, "function_ref"
    # 3) Binary-global fallback: a uniquely named key/iv table extracted from
    # object symbols (common when initialization and cipher are separate
    # functions and the caller only passes a context struct).
    def _is_global_key_table(t) -> bool:
        low = ((t.function or "") + " " + (t.matched_algorithm or "")).lower()
        if t.kind != "xor_key" or len(t.values) not in key_sizes:
            return False
        if t.matched_algorithm in {"key_material", "iv_material"}:
            return "iv" not in t.matched_algorithm
        return "key" in low and "iv" not in low and "tea_" not in low and "rc4_" not in low

    if result["key"] is None:
        key_tables = [t for t in extraction.tables if _is_global_key_table(t)]
        if len(key_tables) == 1:
            t = key_tables[0]
            result["key"], result["key_address"], result["key_table"], result["key_source"] = t.values, t.address, t, "global_table"
    if want_iv and result["iv"] is None:
        iv_tables_global = [
            t for t in extraction.tables
            if t.kind == "xor_key" and len(t.values) >= 16
            and (t.matched_algorithm == "iv_material" or "iv" in ((t.function or "") + " " + (t.matched_algorithm or "")).lower())
            and "iv" in ((t.function or "") + " " + (t.matched_algorithm or "")).lower()
        ]
        if len(iv_tables_global) == 1:
            t = iv_tables_global[0]
            result["iv"], result["iv_address"], result["iv_table"], result["iv_source"] = t.values[:16], t.address, t, "global_table"
    # Ensure material appears as ConstantTable entries for the UI.
    if result["key"] is not None:
        table = ensure_key_table(
            extraction, view.image, result["key_address"], result["key"], f"{algorithm_prefix}_key",
            entry.name, confidence="medium",
        )
        if result["key_table"] is None:
            result["key_table"] = table
    if want_iv and result["iv"] is not None:
        table = ensure_key_table(
            extraction, view.image, result["iv_address"], result["iv"], f"{algorithm_prefix}_iv",
            entry.name, confidence="medium",
        )
        if result["iv_table"] is None:
            result["iv_table"] = table
    return result


# ---------------------------------------------------------------------------
# RC4

def _rc4_loop_metrics(det: DetectedLoop) -> dict[str, Any]:
    insns = det.loop.instructions
    indexed_byte = 0
    stores = 0
    xor_to_mem = 0
    xors = 0
    for insn in insns:
        for op in insn.operands:
            if op.kind == "mem" and op.mem is not None and op.mem.size == 1 and op.mem.index is not None:
                indexed_byte += 1
        if insn.dest_mem is not None and insn.operands[0].kind == "mem":
            ref = insn.operands[0].mem
            if ref.index is not None or (ref.base or "").lower() not in {"rbp", "rsp"}:
                stores += 1
        if is_actual_xor(insn):
            xors += 1
            if insn.dest_mem is not None:
                xor_to_mem += 1
    swap_like = indexed_byte >= 4 and stores >= 2
    return {"indexed_byte": indexed_byte, "stores": stores, "xors": xors,
            "xor_to_mem": xor_to_mem, "swap_like": swap_like}


def _rc4_key(
    view: Disassembly,
    entry,
    flows: dict[int, FunctionDataflow],
    extraction: ConstantExtraction,
) -> tuple[int | None, bytes | None, ConstantTable | None, str | None]:
    for caller, flow, insn in _caller_calls(view, entry, flows):
        args = flow.call_args(insn, 8)
        candidates: list[tuple[int, int, bytes]] = []
        for idx, value in enumerate(args):
            addr = value_address(value, view.image)
            if addr is None or not view.image.is_data_address(addr):
                continue
            size = 16
            if idx + 1 < len(args):
                nxt = args[idx + 1]
                if nxt.kind == "const" and nxt.const is not None and 1 <= int(nxt.const) <= 128:
                    size = int(nxt.const)
            raw = view.image.read_va(addr, size)
            if raw is None or len(raw) == 0:
                continue
            sym = view.image.object_symbol_near(addr, window=16)
            low = sym.name.lower() if sym else ""
            score = 2 if "key" in low else 0
            if idx == 0:
                score += 1
            candidates.append((score, addr, raw))
        if candidates:
            candidates.sort(key=lambda item: -item[0])
            _score, addr, raw = candidates[0]
            table = ensure_key_table(extraction, view.image, addr, raw, "rc4_key", entry.name, confidence="high")
            return addr, raw, table, f"caller:{caller.name}"
    addr, raw, table = key_from_function_refs(view, entry, extraction, 16)
    if raw is not None:
        table = ensure_key_table(extraction, view.image, addr, raw, "rc4_key", entry.name, confidence="medium")
        return addr, raw, table, "function_ref"
    return None, None, None, None


def detect_rc4(
    view: Disassembly,
    entry,
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
    extraction: ConstantExtraction,
    rules: Rules,
) -> FunctionCandidate | None:
    f_loops = [lp for lp in loops if lp.function_start == entry.start]
    if not f_loops:
        return None
    low_name = entry.name.lower()
    name_hint = "rc4" in low_name or "arc4" in low_name
    metrics = [(det, _rc4_loop_metrics(det)) for det in f_loops]
    ksa_loops = [(d, m) for d, m in metrics if m["swap_like"] and d.iterations == 256 and m["xors"] == 0]
    if not ksa_loops:
        ksa_loops = [(d, m) for d, m in metrics if m["swap_like"] and d.iterations == 256 and m["xor_to_mem"] == 0]
    prga_loops = [(d, m) for d, m in metrics if m["swap_like"] and m["xors"] > 0 and (d.iterations != 256 or m["xor_to_mem"] > 0)]
    prga_loops = [(d, m) for d, m in prga_loops if (d, m) not in ksa_loops]
    if not name_hint:
        # Structural RC4 needs both phases in the same function.
        if not (ksa_loops and prga_loops):
            return None
    else:
        if not ksa_loops and "ksa" in low_name:
            ksa_loops = [(d, m) for d, m in metrics if d.iterations == 256] or metrics[:1]
        if not prga_loops and any(tok in low_name for tok in ("prga", "crypt", "stream")):
            prga_loops = [(d, m) for d, m in metrics if m["xors"] > 0 and (d, m) not in ksa_loops]
        if not ksa_loops and not prga_loops:
            # Last-resort name hint: use the loop with XOR as PRGA.
            prga_loops = [(d, m) for d, m in metrics if m["xors"] > 0] or metrics[:1]
    if not ksa_loops and not prga_loops:
        return None
    key_addr, key_bytes, key_table, key_source = _rc4_key(view, entry, flows, extraction)
    steps: list[StepCandidate] = []
    used_loops: set[int] = set()
    key_preview = key_bytes.hex() if key_bytes else "{KEY}"
    for det, metric in sorted({id(d): (d, m) for d, m in ksa_loops + prga_loops}.values(), key=lambda x: x[0].header):
        is_ksa = (det, metric) in ksa_loops
        used_loops.add(det.header)
        if is_ksa:
            op = "RC4 KSA: initialize S[0..255] and shuffle S[i] with S[j] = (j + S[i] + key[i % keylen]) & 0xff"
            summary = f"j = (j + S[i] + key[i % keylen]) & 0xff; swap(S[i], S[j]); KEY={key_preview[:32]}"
            kind = "swap"
            conf = "high" if (det.iterations == 256 or name_hint) else "medium"
            notes = ["KSA S 盒运行时生成，不在静态常量表中；初始化循环 0..255"]
        else:
            op = "RC4 PRGA: i=(i+1)&0xff; j=(j+S[i])&0xff; swap; output ^= S[(S[i]+S[j])&0xff]"
            summary = "生成密钥流字节并与输入/输出缓冲逐字节 XOR"
            kind = "xor"
            conf = "high" if (metric["xor_to_mem"] > 0 or name_hint) else "medium"
            notes = []
            if det.iterations is None:
                notes.append("循环次数运行时确定，请确认")
        if det.iterations is None and is_ksa:
            notes.append("KSA 循环次数未能静态确认为 256，请人工确认")
        meta = {
            "algorithm": "RC4", "phase": "KSA" if is_ksa else "PRGA",
            "rounds": None, "initial_sbox_size": 256, "key_bytes": key_bytes.hex() if key_bytes else None,
            "key_source": key_source, "key_table_id": key_table.id if key_table else None,
            "loop_header": det.header, "xor_to_mem": metric["xor_to_mem"],
        }
        steps.append(StepCandidate(
            function=entry.name, function_start=entry.start, address=det.header, kind=kind,
            operation=op, operand_summary=summary, operand_address=(key_table.address if key_table else None),
            loop_info=loop_metadata(det), confidence=conf, notes="；".join(notes),
            algorithm="RC4", variant=None, invertible="yes", tables=[key_table.id] if key_table else [],
            metadata=meta,
        ))
    steps.sort(key=lambda s: s.address)
    for idx, step in enumerate(steps, 1):
        step.metadata["phase_index"] = idx
    conf = "high" if (name_hint or (ksa_loops and prga_loops)) else "medium"
    notes = []
    if key_bytes is None:
        notes.append("RC4 密钥未从静态常量/调用参数提取，代码骨架保留 {KEY} 占位")
    if not (ksa_loops and prga_loops):
        notes.append("同一函数内只识别到 RC4 的一个阶段；另一阶段可能位于其他函数，需结合调用链确认")
    notes.append("RC4 KSA S 盒在运行时生成；keylen 与 PRGA 输出长度需按反汇编确认")
    candidate = FunctionCandidate(
        function=entry.name, start=entry.start, end=entry.end, steps=steps, algorithm="RC4",
        variant=None, confidence=conf, invertible="yes",
        evidence=[f"name_hint={name_hint}", f"ksa={[hex(d.header) for d, _ in ksa_loops]}",
                  f"prga={[hex(d.header) for d, _ in prga_loops]}", f"key_source={key_source}"],
        notes=notes[0] if notes else "", tables=[key_table.id] if key_table else [],
        priority=40, consumed_loops={lp.header for lp in f_loops},
        metadata={"key_bytes": key_bytes.hex() if key_bytes else None,
                  "key_table_id": key_table.id if key_table else None,
                  "ksa_headers": [d.header for d, _ in ksa_loops],
                  "prga_headers": [d.header for d, _ in prga_loops],
                  "key_source": key_source, "phases": len(steps)},
        kind="algorithm",
    )
    return candidate


# ---------------------------------------------------------------------------
# AES

def detect_aes(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
) -> list[FunctionCandidate]:
    aes_tables = [
        t for t in extraction.tables
        if (t.matched_algorithm or "").lower() in {"aes_sbox", "aes_inv_sbox", "aes_sbox_modified", "aes_inv_sbox_modified"}
        or ((t.kind in {"sbox", "inv_sbox"}) and (t.matched_algorithm or "").lower().startswith("aes"))
    ]
    if not aes_tables:
        return []
    base_entries = _functions_referencing_tables(view, extraction, aes_tables)
    entries = list(base_entries)
    # Wrappers such as AES_CBC_encrypt_buffer / Cipher may not touch the
    # S-box directly; include functions that call AES helpers.
    for e in view.function_entries:
        if e in entries:
            continue
        if any(any(tok in n for tok in _AES_CALL_TOKENS) for n in _callee_names(view, e)):
            entries.append(e)
    name_entries = [e for e in view.function_entries if any(tok in e.name.lower() for tok in ("aes", "rijndael"))]
    if not name_entries:
        # Name hint may be in a different function (e.g. wrapper); use it as
        # binary-level evidence only if at least one function actually uses
        # the AES S-box table.
        name_entries = []
    all_names = " ".join(e.name.lower() for e in view.function_entries)
    cbc_evidence = "cbc" in all_names
    ecb_evidence = "ecb" in all_names
    # Also inspect short strings in data sections for mode hints.
    if not (cbc_evidence or ecb_evidence):
        for section in view.image.sections:
            if section.executable or not section.data or section.size > 2_000_000:
                continue
            low = section.data[:500_000].lower()
            if b"cbc" in low:
                cbc_evidence = True
            if b"ecb" in low:
                ecb_evidence = True
    iv_tables = [t for t in extraction.tables if (t.matched_algorithm or "") == "aes_iv" or (t.function or "").lower().find("iv") >= 0]
    mode_default = "AES_CBC" if (cbc_evidence or iv_tables) else "AES_ECB"
    candidates: list[FunctionCandidate] = []
    seen_funcs: set[int] = set()
    for entry in entries:
        if entry.start in seen_funcs:
            continue
        seen_funcs.add(entry.start)
        low = entry.name.lower()
        # Skip key-schedule / init / decryption helpers when an encryption
        # path exists.  They are still part of the algorithm but are not the
        # transform-chain step themselves.
        if any(tok in low for tok in ("key", "expand", "schedule", "init", "set_iv", "setiv", "ctx")):
            continue
        if any(tok in low for tok in ("decrypt", "inv_cipher", "invcipher")):
            continue
        f_loops = [lp for lp in loops if lp.function_start == entry.start]
        f_insns = view.instructions_in_range(entry.start, entry.end)
        uses = table_uses_in(view, entry, flows.get(entry.start), extraction)
        sbox_uses = [u for u in uses if u.table in aes_tables]
        aes_helper = any(tok in low for tok in (
            "subword", "sub_word", "subbytes", "sub_bytes", "xtime", "gmul", "mixcolumn",
            "mix_column", "shiftrow", "shift_row", "addroundkey", "add_round_key", "invsub",
            "invshift", "invmix",
        ))
        callee_names = _callee_names(view, entry)
        aes_call = any(any(tok in n for tok in _AES_CALL_TOKENS) for n in callee_names)
        primary_name = any(tok in low for tok in ("aes", "rijndael", "cipher", "encrypt")) and not aes_helper
        name_aes = (primary_name and (bool(sbox_uses) or aes_call)) or (
            bool(name_entries) and bool(sbox_uses) and not aes_helper
        )
        imms = {int(imm) & 0xFFFFFFFF for i in f_insns for imm in i.imm_values}
        mix_evidence = any(v in {0x1B, 0x0E, 0x0B, 0x0D, 0x09, 0x02, 0x03} for v in imms)
        structural = bool(sbox_uses) and (mix_evidence or len(f_loops) >= 2) and bool(actual_xors(f_insns))
        if not (name_aes or structural):
            continue
        mode = mode_default
        if "ecb" in low and "cbc" not in low:
            mode = "AES_ECB"
        elif "cbc" in low:
            mode = "AES_CBC"
        round_loop = next((lp for lp in f_loops if lp.iterations in {10, 12, 14}), None)
        material = _collect_material(view, entry, flows, extraction, want_iv=(mode == "AES_CBC"),
                                     key_sizes=(16, 24, 32), algorithm_prefix="aes")
        key_bytes = material["key"]
        key_bits = len(key_bytes) * 8 if key_bytes else 128
        rounds = round_loop.iterations if round_loop else {128: 10, 192: 12, 256: 14}.get(key_bits, 10)
        rounds_assumed = round_loop is None
        sbox_table = next((t for t in aes_tables if (t.matched_algorithm or "") in {"aes_sbox", "aes_sbox_modified"}), aes_tables[0])
        inv_table = next((t for t in aes_tables if (t.matched_algorithm or "") in {"aes_inv_sbox", "aes_inv_sbox_modified"}), None)
        modified_sbox = any(t.diff_from_standard for t in aes_tables)
        variant_parts = []
        if modified_sbox:
            variant_parts.append("modified_sbox")
        if rounds != {128: 10, 192: 12, 256: 14}.get(key_bits, 10):
            variant_parts.append("reduced_rounds" if rounds < {128: 10, 192: 12, 256: 14}.get(key_bits, 10) else "modified_rounds")
        variant = "+".join(variant_parts) if variant_parts else None
        direction = "decrypt" if any(tok in low for tok in ("decrypt", "inv_cipher", "invcipher")) else "encrypt"
        lookup_addr = min((u.instruction.address for u in sbox_uses), default=entry.start)
        step_addr = round_loop.header if round_loop else lookup_addr
        loop_info = loop_metadata(round_loop) if round_loop else None
        if loop_info:
            loop_info["rounds"] = rounds
        op = f"AES-{mode.split('_')[1]} {direction}: SubBytes/ShiftRows/MixColumns/AddRoundKey, {rounds} rounds"
        summary = f"128-bit block, key={key_bits} bit, IV={'static' if material['iv'] else '{IV}'}; S-box={sbox_table.id}"
        notes: list[str] = []
        if rounds_assumed:
            notes.append(f"未定位到 10/12/14 轮循环，按 {rounds} 轮（{key_bits}-bit 密钥）推测")
        if key_bytes is None:
            notes.append("密钥未从静态常量/调用参数提取，骨架保留 {KEY} 占位")
        if mode == "AES_CBC" and material["iv"] is None:
            notes.append("IV 未从常量表/调用参数提取，骨架保留 {IV} 占位")
        if modified_sbox:
            notes.append("S-box 与标准 AES S-box 存在差异，按魔改变体处理")
        if mode == "AES_CBC" and not cbc_evidence:
            notes.append("CBC 模式依据 IV 常量/调用推断，请核对链接模式")
        if any(tok in low for tok in ("decrypt", "inv_cipher", "invcipher")):
            notes.append("检测到解密函数；链方向标为 decrypt，反向骨架对应加密")
        # Update tables for key/iv already ensured by _collect_material.
        tables = [sbox_table.id]
        if inv_table:
            tables.append(inv_table.id)
        for t in (material["key_table"], material["iv_table"]):
            if t:
                tables.append(t.id)
        meta = {
            "algorithm": mode, "mode": mode.split("_")[1], "rounds": rounds,
            "rounds_assumed": rounds_assumed, "key_bits": key_bits,
            "key_bytes": key_bytes.hex() if key_bytes else None,
            "key_address": material["key_address"], "key_source": material["key_source"],
            "key_table_id": material["key_table"].id if material["key_table"] else None,
            "iv_bytes": material["iv"].hex() if material["iv"] else None,
            "iv_address": material["iv_address"], "iv_source": material["iv_source"],
            "iv_table_id": material["iv_table"].id if material["iv_table"] else None,
            "sbox_table_id": sbox_table.id,
            "inv_sbox_table_id": inv_table.id if inv_table else None,
            "modified_sbox": modified_sbox, "direction": direction,
            "loop_header": round_loop.header if round_loop else None,
            "cbc_evidence": cbc_evidence, "lookup_address": lookup_addr,
        }
        # Confidence: a referenced S-box + AES naming is strong; pure structural
        # + mix evidence is medium; everything else low.
        if name_aes and (sbox_uses or aes_call):
            conf = "high" if (sbox_uses or aes_call) else "medium"
        elif structural and mix_evidence:
            conf = "medium"
        else:
            conf = "medium" if (sbox_uses or name_aes) else "low"
        step = StepCandidate(
            function=entry.name, function_start=entry.start, address=step_addr,
            kind="sbox", operation=op, operand_summary=summary,
            operand_address=sbox_table.address, loop_info=loop_info, confidence=conf,
            notes="；".join(notes), algorithm=mode, variant=variant, invertible="yes",
            tables=tables, metadata=meta,
        )
        candidates.append(FunctionCandidate(
            function=entry.name, start=entry.start, end=entry.end, steps=[step],
            algorithm=mode, variant=variant, confidence=conf, invertible="yes",
            evidence=[f"sbox_tables={[t.id for t in aes_tables]}", f"name_aes={name_aes}",
                      f"structural={structural}", f"mix={mix_evidence}", f"mode={mode}",
                      f"cbc_evidence={cbc_evidence}", f"key_source={material['key_source']}",
                      f"iv_source={material['iv_source']}"],
            notes=notes[0] if notes else "", tables=tables, priority=31 if mode == "AES_CBC" else 30,
            consumed_loops={lp.header for lp in f_loops}, metadata=meta, kind="algorithm",
        ))
    return candidates


# ---------------------------------------------------------------------------
# SM4 / DES

def detect_sm4(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
) -> list[FunctionCandidate]:
    sm4_tables = [t for t in extraction.tables if (t.matched_algorithm or "").startswith("sm4_")]
    if not sm4_tables:
        return []
    entries = _functions_referencing_tables(view, extraction, sm4_tables)
    for e in view.function_entries:
        if "sm4" in e.name.lower() and e not in entries:
            entries.append(e)
    all_names = " ".join(e.name.lower() for e in view.function_entries)
    cbc_evidence = "cbc" in all_names
    iv_tables = [t for t in extraction.tables if (t.matched_algorithm or "") == "sm4_iv"]
    mode_default = "CBC" if (cbc_evidence or iv_tables) else "ECB"
    candidates: list[FunctionCandidate] = []
    for entry in entries:
        low = entry.name.lower()
        if any(tok in low for tok in ("key", "setkey", "expand", "schedule")):
            continue
        if any(tok in low for tok in ("decrypt", "inv")):
            continue
        sbox = next((t for t in sm4_tables if t.matched_algorithm in {"sm4_sbox", "sm4_sbox_modified"} or t.kind == "sbox"), None)
        ck = next((t for t in sm4_tables if t.matched_algorithm == "sm4_ck"), None)
        fk = next((t for t in sm4_tables if t.matched_algorithm == "sm4_fk"), None)
        name_sm4 = "sm4" in low or any("sm4" in e.name.lower() for e in view.function_entries)
        structural = bool(ck or fk) and bool(sbox)
        if not (name_sm4 or structural):
            continue
        f_loops = [lp for lp in loops if lp.function_start == entry.start]
        round_loop = next((lp for lp in f_loops if lp.iterations == 32), None)
        rounds = round_loop.iterations if round_loop else 32
        mode = "CBC" if ("cbc" in low or ("ecb" not in low and mode_default == "CBC")) else "ECB"
        if "ecb" in low:
            mode = "ECB"
        material = _collect_material(view, entry, flows, extraction, want_iv=(mode == "CBC"),
                                     key_sizes=(16,), algorithm_prefix="sm4")
        modified = any(t.diff_from_standard for t in sm4_tables if t.kind == "sbox" or "sbox" in (t.matched_algorithm or ""))
        variant = "modified_sbox" if modified else None
        notes = []
        if round_loop is None:
            notes.append("未定位到 32 轮循环，按 SM4 标准 32 轮推测")
        if material["key"] is None:
            notes.append("密钥未提取，骨架保留 {KEY} 占位")
        if mode == "CBC" and material["iv"] is None:
            notes.append("IV 未提取，骨架保留 {IV} 占位")
        if modified:
            notes.append("SM4 S-box 存在差异，按魔改变体处理")
        step_addr = round_loop.header if round_loop else entry.start
        loop_info = loop_metadata(round_loop) if round_loop else None
        if loop_info:
            loop_info["rounds"] = rounds
        op = f"SM4-{mode} encrypt: 32 unbalanced Feistel rounds (S-box + L transform)"
        summary = f"128-bit block, key=128 bit, IV={'static' if material['iv'] else '{IV}'}; S-box={sbox.id if sbox else '?'}"
        tables = [t.id for t in sm4_tables]
        meta = {
            "algorithm": "SM4", "mode": mode, "rounds": rounds, "direction": "encrypt",
            "key_bytes": material["key"].hex() if material["key"] else None,
            "key_table_id": material["key_table"].id if material["key_table"] else None,
            "iv_bytes": material["iv"].hex() if material["iv"] else None,
            "iv_table_id": material["iv_table"].id if material["iv_table"] else None,
            "sbox_table_id": sbox.id if sbox else None, "modified_sbox": modified,
            "loop_header": round_loop.header if round_loop else None,
        }
        conf = "high" if name_sm4 and sbox else ("medium" if structural else "low")
        step = StepCandidate(
            function=entry.name, function_start=entry.start, address=step_addr, kind="feistel_round",
            operation=op, operand_summary=summary, operand_address=sbox.address if sbox else None,
            loop_info=loop_info, confidence=conf, notes="；".join(notes), algorithm="SM4",
            variant=variant, invertible="yes", tables=tables, metadata=meta,
        )
        candidates.append(FunctionCandidate(
            function=entry.name, start=entry.start, end=entry.end, steps=[step], algorithm="SM4",
            variant=variant, confidence=conf, invertible="yes",
            evidence=[f"tables={[t.id for t in sm4_tables]}", f"name_sm4={name_sm4}", f"rounds={rounds}"],
            notes=notes[0] if notes else "", tables=tables, priority=51,
            consumed_loops={lp.header for lp in f_loops}, metadata=meta, kind="algorithm",
        ))
    return candidates


def detect_des(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
) -> list[FunctionCandidate]:
    des_tables = [t for t in extraction.tables if (t.matched_algorithm or "").startswith("des_")]
    if not des_tables:
        return []
    entries = _functions_referencing_tables(view, extraction, des_tables)
    for e in view.function_entries:
        if "des" in e.name.lower() and e not in entries:
            entries.append(e)
    candidates: list[FunctionCandidate] = []
    for entry in entries:
        low = entry.name.lower()
        if any(tok in low for tok in ("key", "schedule", "expand", "decrypt")):
            continue
        name_des = any(tok in low for tok in ("des_", "_des", "des3")) or low.startswith("des")
        structural = sum(1 for t in des_tables if t.matched_algorithm in {"des_ip", "des_fp", "des_e", "des_p"}) >= 2
        if not (name_des or structural):
            continue
        f_loops = [lp for lp in loops if lp.function_start == entry.start]
        round_loop = next((lp for lp in f_loops if lp.iterations == 16), None)
        rounds = round_loop.iterations if round_loop else 16
        step_addr = round_loop.header if round_loop else entry.start
        loop_info = loop_metadata(round_loop) if round_loop else None
        meta = {"algorithm": "DES", "rounds": rounds, "direction": "encrypt", "loop_header": round_loop.header if round_loop else None,
                "table_ids": [t.id for t in des_tables]}
        step = StepCandidate(
            function=entry.name, function_start=entry.start, address=step_addr, kind="feistel_round",
            operation=f"DES encrypt: 16-round Feistel with IP/FP, E expansion and S-boxes ({rounds} rounds)",
            operand_summary="64-bit block, 56-bit key schedule, 16 Feistel rounds",
            operand_address=des_tables[0].address, loop_info=loop_info, confidence="high" if name_des else "medium",
            notes="DES 指纹：IP/FP/E/P 置换表；轮密钥生成与 S-box 需人工核对",
            algorithm="DES", variant=None, invertible="yes", tables=[t.id for t in des_tables], metadata=meta,
        )
        candidates.append(FunctionCandidate(
            function=entry.name, start=entry.start, end=entry.end, steps=[step], algorithm="DES",
            variant=None, confidence=step.confidence, invertible="yes",
            evidence=[f"tables={[t.id for t in des_tables]}", f"name_des={name_des}"],
            notes="", tables=[t.id for t in des_tables], priority=50,
            consumed_loops={lp.header for lp in f_loops}, metadata=meta, kind="algorithm",
        ))
    return candidates


# ---------------------------------------------------------------------------
# Simple loop arithmetic

def _classify_simple_loop(
    view: Disassembly,
    entry,
    det: DetectedLoop,
    flow: FunctionDataflow | None,
    extraction: ConstantExtraction,
    rules: Rules,
) -> StepCandidate | None:
    insns = det.loop.instructions
    if has_mnemonic(insns, ROTATE_MNEMONICS):
        return None
    if actual_xors(insns):
        return None
    uses = table_uses_in(view, entry, flow, extraction, insns)
    if uses:
        return None
    if any(i.mnemonic in {"mul", "imul"} for i in insns):
        # Multiplication loop with immediate.
        mul_insns = [i for i in insns if i.mnemonic in {"mul", "imul"}]
        imm = None
        for m in mul_insns:
            for o in m.operands:
                if o.kind == "imm" and o.imm is not None:
                    imm = int(o.imm) & 0xFFFFFFFF
        unit = det.data_unit or 1
        modulus = 1 << (8 * unit)
        if imm is not None and imm % 2 == 1:
            inv = "yes"
            note = f"乘数 {imm:#x} 为奇数，模 2^{8 * unit} 可逆"
        elif imm is not None:
            inv = "partial"
            note = f"乘数 {imm:#x} 为偶数，模 2^{8 * unit} 不可逆（丢失低位），仅可部分还原"
        else:
            inv = "unknown"
            note = "乘法常量为运行时寄存器，无法判定可逆性"
        if det.iterations is None:
            note += "；循环次数运行时确定，请确认"
        kind = "mul"
        op = f"multiply {('byte' if unit == 1 else str(unit) + '-byte')} by {imm:#x}" if imm is not None else "multiply by runtime constant"
        summary = f"buf[i] *= {imm:#x}" if imm is not None else "buf[i] *= {runtime}"
        meta = {"key_imm": imm, "unit": unit, "modulus_bits": 8 * unit, "runtime_key": imm is None,
                "loop_header": det.header, "loop_start": det.loop_start, "loop_end": det.loop_end}
        return StepCandidate(
            function=entry.name, function_start=entry.start, address=det.header, kind=kind,
            operation=op, operand_summary=summary, operand_address=det.header,
            loop_info=loop_metadata(det), confidence="high" if det.iterations is not None and imm is not None else "low",
            notes=note, algorithm=None, variant=None, invertible=inv, tables=[], metadata=meta,
        )
    shifts = [(i, a, d) for i, a, d in shift_events(insns) if a is not None and a > 0]
    shifts = [(i, a, d) for i, a, d in shifts if (i.operands and i.operands[0].kind in {"mem", "reg"})]
    # Exclude pure index-scaling shifts if there is no buffer store.
    stores = [i for i in insns if i.dest_mem is not None and i.operands[0].kind == "mem"]
    data_stores = [i for i in stores if (i.dest_mem.index is not None or (i.dest_mem.base or "").lower() not in {"rbp", "rsp"})]
    if shifts and data_stores:
        # Prefer a rotate with a data buffer store; if only plain shifts,
        # mark them partially invertible (left/right shift loses bits).
        rotate = next(((i, a, d) for i, a, d in shifts if d in ROTATE_MNEMONICS), None)
        insn, amount, direction = rotate or shifts[0]
        is_rotate = direction in ROTATE_MNEMONICS
        kind = "rotate" if is_rotate else "shift"
        op = f"{'rotate' if is_rotate else 'shift'} {direction} by {amount}"
        summary = f"buf[i] {direction} {amount}"
        inv = "yes" if is_rotate else "partial"
        note = ("循环移位可逆（反向移动相同位数）" if is_rotate else "普通移位丢失位，逆运算需额外高位/低位信息（标 partial）")
        if det.iterations is None:
            note += "；循环次数运行时确定，请确认"
        meta = {"key_imm": amount, "direction": direction, "unit": det.data_unit or 1,
                "loop_header": det.header, "loop_start": det.loop_start, "loop_end": det.loop_end}
        return StepCandidate(
            function=entry.name, function_start=entry.start, address=det.header, kind=kind,
            operation=op, operand_summary=summary, operand_address=det.header,
            loop_info=loop_metadata(det), confidence="high" if det.iterations is not None else "low",
            notes=note, algorithm=None, variant=None, invertible=inv, tables=[], metadata=meta,
        )
    # Add / subtract data loop.  GCC often lowers `buf[i] += k` to
    # `lea edx, [rax + k]` followed by a buffer store instead of `add [mem], k`.
    add_candidates: list[tuple[Instruction, int, str]] = []
    for insn in insns:
        if insn.mnemonic not in {"add", "sub", "adds", "subs"}:
            continue
        imms = [int(o.imm) for o in insn.operands if o.kind == "imm" and o.imm is not None]
        if not imms:
            continue
        imm = imms[-1] & 0xFFFFFFFF
        if imm == 0:
            continue
        dest = insn.operands[0] if insn.operands else None
        if dest is None:
            continue
        kind = "sub" if insn.mnemonic in {"sub", "subs"} else "add"
        if dest.kind == "mem" and dest.mem is not None:
            ref = dest.mem
            # Skip stack loop counters (no index, rbp/rsp base).
            if ref.index is None and (ref.base or "").lower() in {"rbp", "rsp"}:
                continue
            add_candidates.append((insn, imm, kind))
        elif dest.kind == "reg" and data_stores:
            add_candidates.append((insn, imm, kind))
    # LEA-based add/sub (compiler strength reduction): dest reg must feed a
    # data-buffer store later in the same loop.
    for idx, insn in enumerate(insns):
        if insn.mnemonic not in {"lea", "leaq"} or len(insn.operands) < 2:
            continue
        dest, src = insn.operands[0], insn.operands[1]
        if dest.kind != "reg" or src.kind != "mem" or src.mem is None:
            continue
        ref = src.mem
        base = (ref.base or "").lower()
        if base in {"rbp", "rsp", "rip", "eip"} or ref.index is not None or ref.disp == 0:
            continue
        dest_reg = canon_reg(dest.reg)
        feeds_store = False
        for later in insns[idx + 1:]:
            if later.dest_mem is None or not later.operands:
                continue
            for src_op in later.operands[1:]:
                if src_op.kind == "reg" and canon_reg(src_op.reg) == dest_reg:
                    feeds_store = True
                    break
            if feeds_store:
                break
        if not feeds_store:
            continue
        kind = "sub" if ref.disp < 0 else "add"
        add_candidates.append((insn, abs(int(ref.disp)) & 0xFFFFFFFF, kind))
    if add_candidates:
        # Prefer an instruction directly updating data memory, then LEA/add.
        direct = [c for c in add_candidates if c[0].dest_mem is not None]
        insn, imm, kind = direct[0] if direct else add_candidates[0]
        sign = "-" if kind == "sub" else "+"
        unit = det.data_unit or (insn.dest_mem.size if insn.dest_mem else 1) or 1
        op = f"{kind} {('byte' if unit == 1 else str(unit) + '-byte')} with {imm:#x}"
        summary = f"buf[i] {sign}= {imm:#x}"
        note = ""
        if det.iterations is None:
            note = "循环次数运行时确定，请确认"
        meta = {"key_imm": imm, "unit": unit, "loop_header": det.header,
                "loop_start": det.loop_start, "loop_end": det.loop_end}
        return StepCandidate(
            function=entry.name, function_start=entry.start, address=det.header, kind=kind,
            operation=op, operand_summary=summary, operand_address=insn.address,
            loop_info=loop_metadata(det), confidence="high" if det.iterations is not None else "low",
            notes=note, algorithm=None, variant=None, invertible="yes", tables=[], metadata=meta,
        )
    # Generic swap loop: indexed byte reads/writes without S-box/table.
    indexed_ops = 0
    for insn in insns:
        for op in insn.operands:
            if op.kind == "mem" and op.mem is not None and op.mem.index is not None and op.mem.size == 1:
                indexed_ops += 1
    if indexed_ops >= 4 and len(data_stores) >= 2:
        note = "交换循环结构；交换为自逆操作"
        if det.iterations is None:
            note += "；循环次数运行时确定，请确认"
        meta = {"loop_header": det.header, "loop_start": det.loop_start, "loop_end": det.loop_end,
                "unit": 1, "key_imm": None, "swap": True}
        return StepCandidate(
            function=entry.name, function_start=entry.start, address=det.header, kind="swap",
            operation="swap bytes in-place using indexed array accesses", operand_summary="swap buf[i], buf[j]",
            operand_address=det.header, loop_info=loop_metadata(det),
            confidence="medium" if det.iterations is not None else "low", notes=note,
            algorithm=None, variant=None, invertible="yes", tables=[], metadata=meta,
        )
    return None


# ---------------------------------------------------------------------------
# top-level classification

def classify_functions(
    view: Disassembly,
    rules: Rules,
    extraction: ConstantExtraction,
    loops: list[DetectedLoop],
    flows: dict[int, FunctionDataflow],
) -> Classification:
    candidates: list[FunctionCandidate] = []
    logs: list[str] = []
    consumed: set[tuple[int, int]] = set()

    def add_candidate(cand: FunctionCandidate, consume_all_function_loops: bool = False) -> None:
        candidates.append(cand)
        if consume_all_function_loops:
            for lp in loops:
                if lp.function_start == cand.start:
                    consumed.add((cand.start, lp.header))
                    cand.consumed_loops.add(lp.header)
        else:
            for header in cand.consumed_loops:
                consumed.add((cand.start, header))

    # 1) RC4 (must run before generic XOR/simple-loop classification).
    for entry in view.function_entries:
        cand = detect_rc4(view, entry, loops, flows, extraction, rules)
        if cand is not None:
            add_candidate(cand, consume_all_function_loops=True)
            logs.append(f"{entry.name}: 识别到 RC4（KSA/PRGA 指纹）")
    # 2) TEA/XTEA/XXTEA.
    for entry in view.function_entries:
        insns = view.instructions_in_range(entry.start, entry.end)
        f_loops = [lp for lp in loops if lp.function_start == entry.start]
        cand = classify_tea_family(view, entry, insns, f_loops, flows, extraction, rules)
        if cand is not None:
            add_candidate(cand, consume_all_function_loops=True)
            logs.append(f"{entry.name}: 识别到 {cand.algorithm}（delta/轮结构指纹）")
    # 3) Base64 and hash detectors return per-function candidates.
    b64_cands, b64_logs = detect_base64(view, rules, extraction, flows, loops)
    for cand in b64_cands:
        add_candidate(cand, consume_all_function_loops=True)
    logs.extend(b64_logs)
    hash_cands, hash_logs = detect_hashes(view, rules, extraction, flows, loops)
    for cand in hash_cands:
        add_candidate(cand, consume_all_function_loops=True)
    logs.extend(hash_logs)
    # 4) AES, SM4, DES.
    for detector in (detect_aes, detect_sm4, detect_des):
        for cand in detector(view, rules, extraction, loops, flows):
            add_candidate(cand, consume_all_function_loops=True)
            logs.append(f"{cand.function}: 识别到 {cand.algorithm}" + (f" ({cand.variant})" if cand.variant else ""))
    # 4b) Once AES is recognised, its key-schedule / round-primitive helpers
    # (KeyExpansion, SubBytes, MixColumns, ...) are internal details of that
    # algorithm, not independent Feistel/ARX/simple-loop transforms.  Protect
    # them from generic classifiers so a real tiny-AES binary does not produce
    # spurious extra steps in the chain.
    aes_present = any(c.algorithm in {"AES_CBC", "AES_ECB"} for c in candidates)
    if aes_present:
        protected_starts = {e.start for e in view.function_entries if is_aes_helper_name(e.name)}
        for lp in loops:
            if lp.function_start in protected_starts:
                consumed.add((lp.function_start, lp.header))
            # Also protect nested loops inside helper functions whose caller
            # was protected indirectly (function_start covers all).
    # 5) Structure-level fingerprints.
    for cand in detect_feistel(view, rules, extraction, loops, flows, consumed):
        add_candidate(cand)
    for cand in detect_generic_arx(view, rules, extraction, loops, flows, consumed):
        add_candidate(cand)

    # 6) Simple loop classification for functions without a known algorithm.
    algorithm_funcs = {c.start for c in candidates if c.kind == "algorithm"}
    simple_by_func: dict[int, list[StepCandidate]] = defaultdict(list)
    for det in loops:
        if det.function_start in algorithm_funcs:
            continue
        if (det.function_start, det.header) in consumed:
            continue
        entry = view.function_at(det.header)
        if entry is None:
            continue
        # Skip outer loops that contain an inner loop; classify inner loops.
        contains_inner = any(
            other is not det and det.start <= other.start and other.end <= det.end
            and (other.end - other.start) < (det.end - det.start)
            for other in loops if other.function_start == det.function_start
        )
        if contains_inner:
            continue
        flow = flows.get(entry.start)
        step = classify_sbox_loop(view, entry, det, flow, extraction, rules)
        if step is None:
            step = classify_permute_loop(view, entry, det, flow, extraction, rules)
        if step is None:
            step = classify_xor_loop(view, entry, det, flow, extraction, rules)
        if step is None:
            step = _classify_simple_loop(view, entry, det, flow, extraction, rules)
        if step is not None:
            simple_by_func[entry.start].append(step)
            consumed.add((entry.start, det.header))
    for start, steps in simple_by_func.items():
        entry = next((e for e in view.function_entries if e.start == start), None)
        if entry is None:
            continue
        steps.sort(key=lambda s: s.address)
        algorithms = {s.algorithm for s in steps if s.algorithm}
        common_algorithm = next(iter(algorithms)) if len(algorithms) == 1 and len(steps) == 1 else None
        confidence = min((s.confidence for s in steps), key=confidence_rank)
        invertible = combine_invertible([s.invertible for s in steps])
        tables = sorted({tid for s in steps for tid in s.tables})
        cand = FunctionCandidate(
            function=entry.name, start=entry.start, end=entry.end, steps=steps,
            algorithm=common_algorithm, variant=None, confidence=confidence, invertible=invertible,
            evidence=[f"loops={[hex(s.address) for s in steps]}"], notes="",
            tables=tables, priority=100, consumed_loops={s.metadata.get("loop_header", s.address) for s in steps},
            metadata={"step_count": len(steps)}, kind="transform",
        )
        candidates.append(cand)

    # 7) Straight-line single XOR for functions with no candidate at all.
    covered_funcs = {c.start for c in candidates}
    for entry in view.function_entries:
        if entry.start in covered_funcs:
            continue
        flow = flows.get(entry.start)
        step = classify_straight_line_xor(view, entry, flow, extraction, rules)
        if step is not None:
            cand = FunctionCandidate(
                function=entry.name, start=entry.start, end=entry.end, steps=[step],
                algorithm=step.algorithm, variant=None, confidence=step.confidence,
                invertible=step.invertible, evidence=["single memory xor with immediate"],
                notes="", tables=[], priority=110, consumed_loops=set(),
                metadata={"step_count": 1, "straight_line": True}, kind="transform",
            )
            candidates.append(cand)

    candidates.sort(key=lambda c: (c.start, c.priority, c.first_address))
    algorithms = _build_algorithm_matches(candidates, rules)
    return Classification(candidates=candidates, algorithms=algorithms, logs=logs, consumed_loops=consumed)


def _build_algorithm_matches(candidates: list[FunctionCandidate], rules: Rules) -> list[AlgorithmMatch]:
    grouped: dict[str, list[tuple[FunctionCandidate, StepCandidate]]] = defaultdict(list)
    for cand in candidates:
        for step in cand.steps:
            if step.algorithm:
                grouped[step.algorithm].append((cand, step))
        if cand.algorithm and not any(s.algorithm == cand.algorithm for s in cand.steps):
            grouped[cand.algorithm].append((cand, cand.steps[0] if cand.steps else None))
    matches: list[AlgorithmMatch] = []
    for name, items in grouped.items():
        ranked = sorted(
            ((c, s) for c, s in items if s is not None),
            key=lambda cs: (-confidence_rank(cs[0].confidence), cs[0].start),
        )
        if not ranked:
            continue
        best_cand, best_step = ranked[0]
        variants = [s.variant for _c, s in ranked if s.variant]
        variant = best_step.variant or (variants[0] if variants else None)
        rule = rules.algorithm_rule(name)
        invertible = rule.get("invertible") if isinstance(rule, dict) else None
        if not invertible:
            invertible = combine_invertible([s.invertible for _c, s in ranked])
        evidence: list[str] = []
        for c, s in ranked:
            for item in c.evidence:
                if item not in evidence:
                    evidence.append(item)
            if s.operation not in evidence:
                evidence.append(s.operation)
        tables = sorted({tid for c, _s in ranked for tid in c.tables})
        matches.append(AlgorithmMatch(
            name=name, variant=variant, confidence=best_cand.confidence,
            function=best_cand.function, address=best_cand.first_address,
            is_invertible=str(invertible), evidence=evidence[:12], constant_tables=tables,
            notes=best_cand.notes,
        ))
        # Ensure the rule's display data is not silently dropped; notes fold
        # in the human-readable variant checks.
        checks = rule.get("variant_checks") if isinstance(rule, dict) else None
        if checks:
            matches[-1].notes = (matches[-1].notes + "；变体检查: " + ", ".join(map(str, checks))).strip("；")
    matches.sort(key=lambda m: (m.address, m.name))
    return matches
