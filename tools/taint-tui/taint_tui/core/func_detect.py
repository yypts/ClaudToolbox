"""Function discovery: symbol table + recursive call targets + prologue scan.

Symbol sizes are used where available.  For stripped/optimised binaries the
boundaries are inferred and the result is explicitly marked with a lower
confidence instead of pretending to be exact.
"""
from __future__ import annotations

from dataclasses import dataclass

from .binary_loader import LoadedBinary
from .cfg import build_cfg
from .disasm_engine import DecodedInsn, DisasmEngine
from .model import FunctionInfo

MAX_INFERRED_FUNCTION = 0x4000


@dataclass
class Candidate:
    address: int
    name: str | None
    size: int
    confidence: str
    origin: str
    is_exported: bool = False
    notes: str = ""
    fixed_end: int | None = None


def _exec_limit(loaded: LoadedBinary, address: int) -> int:
    seg = next((s for s in loaded.segments if s.vaddr <= address < s.vaddr + max(s.memsz, s.filesz)), None)
    if seg is None:
        return address + MAX_INFERRED_FUNCTION
    return seg.vaddr + seg.filesz


def _infer_end(loaded: LoadedBinary, disasm: DisasmEngine, start: int, limit: int) -> int:
    end_limit = min(limit, start + MAX_INFERRED_FUNCTION, _exec_limit(loaded, start))
    raw = loaded.read_vaddr(start, max(1, end_limit - start))
    if not raw:
        return min(limit, start + 4)
    try:
        insns = disasm.decode(raw, start)
    except Exception:
        return min(limit, start + 1)
    last_end = start
    for insn in insns:
        if insn.address >= end_limit:
            break
        last_end = insn.address + insn.size
        if insn.is_ret():
            return last_end
        if insn.is_jump() and not insn.is_conditional_jump():
            return last_end
        if insn.mnemonic in (".byte", "ud2"):
            return last_end
    return last_end


def _prologue_candidates(loaded: LoadedBinary, disasm: DisasmEngine) -> list[int]:
    patterns: list[bytes] = []
    arch = loaded.info.arch  # type: ignore[attr-defined]
    if arch == "x86_64":
        patterns = [b"\x55\x48\x89\xe5", b"\xf3\x0f\x1e\xfa\x55\x48\x89\xe5"]
    elif arch == "x86":
        patterns = [b"\x55\x89\xe5"]
    elif arch == "aarch64":
        patterns = [b"\xfd\x7b\xbf\xa9", b"\xfd\x03\x00\x91"]
    found: list[int] = []
    for seg in loaded.executable_segments():
        raw = loaded.data[seg.file_offset : seg.file_offset + seg.filesz]
        for pat in patterns:
            pos = 0
            while True:
                idx = raw.find(pat, pos)
                if idx < 0:
                    break
                if idx not in found:
                    found.append(seg.vaddr + idx)
                pos = idx + 1
    return found


def _symbol_candidates(loaded: LoadedBinary) -> dict[int, Candidate]:
    out: dict[int, Candidate] = {}
    exported_names: dict[int, bool] = {}
    for sym in loaded.symbols:
        if not sym.is_func or not sym.is_defined or not sym.name:
            continue
        addr = sym.address
        if addr == 0 or not loaded.is_executable_address(addr):
            continue
        if addr in loaded.plt_map or addr in loaded.got_names:
            continue
        existing = out.get(addr)
        name = sym.name
        exported = sym.is_exported or sym.binding in ("STB_GLOBAL", "STB_WEAK", "external")
        if existing is None:
            out[addr] = Candidate(addr, name, sym.size, "high" if sym.size else "medium", sym.origin, exported)
        else:
            # Prefer a named .symtab symbol with a non-zero size.
            if existing.name is None:
                existing.name = name
            if not existing.size and sym.size:
                existing.size = sym.size
                existing.confidence = "high"
            existing.is_exported = existing.is_exported or exported
    return out


def detect_functions(loaded: LoadedBinary, disasm: DisasmEngine) -> list[FunctionInfo]:
    """Discover functions and compute the intraprocedural call graph."""
    candidates = _symbol_candidates(loaded)
    addr_candidates = sorted(candidates)

    def next_symbol_start(addr: int) -> int | None:
        nxt = None
        for other in addr_candidates:
            if other > addr:
                nxt = other
                break
        return nxt

    def add_candidate(addr: int, name: str | None, confidence: str, origin: str, notes: str = "") -> Candidate | None:
        if addr in candidates:
            return candidates[addr]
        if addr == 0 or not loaded.is_executable_address(addr) or addr in loaded.plt_map:
            return None
        cand = Candidate(addr, name, 0, confidence, origin, False, notes)
        candidates[addr] = cand
        return cand

    # Entry point.
    entry = loaded.info.entry_point  # type: ignore[attr-defined]
    if entry is not None and loaded.is_executable_address(entry):
        add_candidate(int(entry), None, "medium", "entry", "入口点函数")
    # Recursive call target discovery. Prologue scanning seeds stripped files.
    if len(candidates) < 3:
        for addr in _prologue_candidates(loaded, disasm):
            add_candidate(addr, None, "low", "prologue", "由函数序言特征推断，未验证可达性")
    # Main iterative discovery.
    discovered_calls: set[int] = set()
    for _round in range(6):
        changed = False
        all_starts = sorted(candidates)
        for start in list(all_starts):
            cand = candidates[start]
            # Determine a safe scan window using the next known start.
            nxt = next((a for a in all_starts if a > start), None)
            hard_limit = _exec_limit(loaded, start)
            if cand.size > 0:
                scan_end = min(start + cand.size, hard_limit)
                if nxt is not None:
                    scan_end = min(scan_end, nxt)
                raw = loaded.read_vaddr(start, max(0, scan_end - start))
            else:
                scan_limit = hard_limit if nxt is None else min(hard_limit, nxt)
                raw = loaded.read_vaddr(start, max(0, min(scan_limit - start, MAX_INFERRED_FUNCTION)))
            if not raw:
                continue
            try:
                insns = disasm.decode(raw, start)
            except Exception:
                continue
            for insn in insns:
                if not insn.is_direct_call():
                    continue
                target = insn.operands[0].imm
                if target is None:
                    continue
                target = int(target)
                if target in loaded.plt_map or target in loaded.got_names:
                    continue
                if not loaded.is_executable_address(target):
                    continue
                if target in candidates:
                    continue
                # Do not split an already-known function at a mid-function call
                # (e.g. thunk/alias symbol); only start a new function if target
                # is outside every candidate's end estimate.
                inside = False
                for other_start in all_starts:
                    if other_start >= target:
                        continue
                    oc = candidates[other_start]
                    if oc.fixed_end is not None:
                        oend = oc.fixed_end
                    elif oc.size > 0:
                        oend = other_start + oc.size
                    else:
                        onxt = next((a for a in all_starts if a > other_start), None)
                        oend = min(_exec_limit(loaded, other_start), onxt or (other_start + MAX_INFERRED_FUNCTION))
                    if other_start < target < oend:
                        inside = True
                        break
                if inside:
                    continue
                newc = add_candidate(target, None, "low", "recursive", "由直接 call 目标递归发现")
                if newc is not None:
                    changed = True
                    discovered_calls.add(target)
                    all_starts = sorted(candidates)
        if not changed:
            break

    # Final boundaries.
    starts = sorted(candidates)
    for idx, start in enumerate(starts):
        cand = candidates[start]
        nxt = starts[idx + 1] if idx + 1 < len(starts) else None
        hard_limit = _exec_limit(loaded, start)
        if nxt is not None and nxt <= start:
            nxt = None
        if cand.size > 0:
            end = start + cand.size
            if nxt is not None and end > nxt:
                end = nxt
            cand.fixed_end = min(end, hard_limit)
        else:
            limit = min(hard_limit, nxt if nxt is not None else hard_limit)
            inferred = _infer_end(loaded, disasm, start, limit)
            cand.fixed_end = max(start + 1, min(inferred, limit))
        # If a symbol has size zero and the inferred end exceeds next start, clamped above.

    # Names.
    for start in starts:
        cand = candidates[start]
        if not cand.name:
            if start == entry:
                cand.name = "entry"
            elif any(c.start == start for c in candidates.values() if c.origin == "prologue"):
                cand.name = f"sub_{start:x}"
            else:
                cand.name = f"sub_{start:x}"
        # Resolve symbol names without size for display where the candidate is
        # a known symbol (e.g. from prologue scan).
        if cand.origin == "symbol":
            pass

    loaded.function_names = {a: c.name for a, c in candidates.items() if c.name}

    # Build FunctionInfo and call graph.
    functions: list[FunctionInfo] = []
    by_addr: dict[int, FunctionInfo] = {}
    raw_insns: dict[int, list[DecodedInsn]] = {}
    for start in starts:
        cand = candidates[start]
        end = cand.fixed_end or start + 1
        raw = loaded.read_vaddr(start, max(0, end - start))
        try:
            insns = disasm.decode(raw, start) if raw else []
        except Exception:
            insns = []
        raw_insns[start] = insns
        notes = cand.notes
        if cand.origin not in ("recursive", "prologue", "entry") and cand.size == 0 and cand.confidence != "high":
            notes = (notes + " 符号大小未知，边界由相邻符号/返回指令推断").strip()
        elif cand.origin in ("recursive", "prologue"):
            notes = (notes + " 非符号表函数，函数边界为启发式推断，可能不准确").strip()
        func = FunctionInfo(
            id=f"fn_{start:08x}",
            name=cand.name or f"sub_{start:x}",
            address=start,
            size=max(0, end - start),
            is_exported=cand.is_exported,
            instructions=len([i for i in insns if i.mnemonic != ".byte"]),
            calls=[],
            called_by=[],
            has_source=False,
            has_sink=False,
            notes=notes,
            confidence=cand.confidence,
        )
        functions.append(func)
        by_addr[start] = func

    call_names: dict[int, set[str]] = {a: set() for a in starts}
    called_by: dict[str, set[str]] = {by_addr[a].name: set() for a in starts}
    for start, insns in raw_insns.items():
        func = by_addr[start]
        for insn in insns:
            if not insn.is_call():
                continue
            rt = loaded.resolve_call_target(insn)
            if rt.kind == "indirect":
                call_names[start].add("indirect")
                continue
            if rt.kind == "import":
                call_names[start].add(rt.name)
                continue
            if rt.kind == "internal" and rt.address in loaded.function_names:
                target_name = loaded.function_names[rt.address]
                call_names[start].add(target_name)
                if target_name in called_by:
                    called_by[target_name].add(func.name)
                continue
            if rt.kind == "internal" and rt.name in called_by:
                call_names[start].add(rt.name)
                called_by[rt.name].add(func.name)
                continue
            call_names[start].add(rt.name)
    for start, func in by_addr.items():
        func.calls = sorted(call_names[start])
        func.called_by = sorted(called_by.get(func.name, set()))
    return functions


def function_for_address(functions: list[FunctionInfo], address: int) -> FunctionInfo | None:
    for func in functions:
        if func.address <= address < func.address + max(func.size, 1):
            return func
    return None


def build_function_cfg(loaded: LoadedBinary, disasm: DisasmEngine, func: FunctionInfo):
    raw = loaded.read_vaddr(func.address, func.size)
    insns = disasm.decode(raw, func.address) if raw else []
    return build_cfg(func, insns, resolve_call=loaded.resolve_call_target), insns
