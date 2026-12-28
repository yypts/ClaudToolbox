"""Transform chain construction.

The tracer flattens reachable functions in call/address order, places input,
compare, step and unresolved-call events on that line, then slices the events
between each input and the next compare.  Intraprocedural expression/taint
details are delegated to ``core.dataflow`` and ``algos``; this module owns the
chain-level ordering, invertibility roll-up and limitations text.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Any

from ..algos.base import Classification, FunctionCandidate, StepCandidate, combine_invertible, confidence_rank
from ..algos.fingerprints import classify_functions
from ..core.dataflow import FunctionDataflow
from ..core.disasm_engine import Disassembly, Instruction, normalize_symbol
from ..core.model import ComparePoint, ConstantTable, InputPoint, TransformChain, TransformStep
from ..core.rules import Rules
from ..trace.compare_detect import CompareMetadata, detect_compare_points
from ..trace.const_table import ConstantExtraction, extract_constant_tables
from ..trace.input_detect import InputMetadata, build_dataflows, detect_input_points
from ..trace.loop_detect import DetectedLoop, detect_loops

_LIBC_WHITELIST = {
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf",
    "puts", "putchar", "fputs", "fputc", "fwrite", "fflush", "perror", "fopen", "fclose",
    "getchar", "putc", "getc", "ungetc", "fseek", "ftell", "rewind", "fread", "fwrite",
    "strlen", "strnlen", "strcpy", "strncpy", "strcat", "strncat", "strchr", "strrchr",
    "strstr", "strcspn", "strspn", "strpbrk", "strtok", "strdup", "strndup", "strerror",
    "memcpy", "memmove", "memset", "memcmp", "memchr", "bcmp", "bzero", "strcmp", "strncmp",
    "strcasecmp", "strncasecmp", "strcoll", "strxfrm",
    "malloc", "calloc", "realloc", "free", "exit", "abort", "atexit", "atoi", "atol", "atoll",
    "strtol", "strtoul", "strtoll", "strtoull", "strtod", "qsort", "bsearch",
    "rand", "srand", "random", "srandom", "time", "clock", "clock_gettime", "gettimeofday",
    "isalpha", "isdigit", "isalnum", "isxdigit", "isspace", "isprint", "tolower", "toupper",
    "fflush", "setbuf", "setvbuf", "fileno", "fdopen", "popen", "pclose",
    "sleep", "usleep", "nanosleep", "signal", "sigaction", "raise", "getpid", "getppid",
    "fgets", "gets", "getline", "getdelim", "scanf", "fscanf", "sscanf", "read", "pread",
    "recv", "recvfrom", "recvmsg", "syscall",
    "__libc_start_main", "__cxa_finalize", "__stack_chk_fail", "__stack_chk_fail_local",
    "__errno_location", "__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc",
    "__assert_fail", "__printf_chk", "__fprintf_chk", "__sprintf_chk", "__snprintf_chk",
    "__memcpy_chk", "__memmove_chk", "__memset_chk", "__strcpy_chk", "__strncpy_chk",
    "__strcat_chk", "__strncat_chk", "__fgets_chk", "__fread_chk", "__read_chk",
    "__isoc99_scanf", "__isoc99_fscanf", "__isoc99_sscanf", "__isoc99_vscanf",
    "__isoc99_vfscanf", "__isoc99_vsscanf",
    "_ITM_deregisterTMCloneTable", "_ITM_registerTMCloneTable", "__gmon_start__",
    "frame_dummy", "register_tm_clones", "deregister_tm_clones", "__do_global_dtors_aux",
    "init", "fini", "_init", "_fini",
}

_IGNORED_INTERNAL_NAMES = {
    "frame_dummy", "register_tm_clones", "deregister_tm_clones", "__do_global_dtors_aux",
    "__libc_csu_init", "__libc_csu_fini", "_init", "_fini", "__gmon_start__",
}


def _norm(name: str | None) -> str:
    return normalize_symbol(name)


def _is_libc(name: str | None) -> bool:
    n = _norm(name)
    if not n:
        return False
    if n in _LIBC_WHITELIST:
        return True
    for prefix in ("__printf_chk", "__fprintf_chk", "__sprintf_chk", "__snprintf_chk",
                   "__memcpy_chk", "__memmove_chk", "__memset_chk", "__strcpy_chk",
                   "__strncpy_chk", "__strcat_chk", "__strncat_chk", "__fgets_chk",
                   "__fread_chk", "__read_chk", "_ITM_", "__cxa_", "__gmon_", "__stack_chk",
                   "__isoc99_", "__uflow", "__overflow", "__underflow", "_IO_"):
        if n.startswith(prefix):
            return True
    return False


_BENIGN_INTERNAL_TOKENS = (
    "init", "key", "expand", "schedule", "setup", "alloc", "free", "clear", "zero",
    "subword", "sub_word", "rotword", "rot_word", "addroundkey", "add_round_key",
    "shiftrow", "shift_row", "mixcolumn", "mix_column", "xorwithiv", "xor_with_iv",
    "ctr_incr", "incr", "round", "sbox", "get_", "set_", "copy", "dup", "cmp",
)


def _is_benign_internal(name: str) -> bool:
    low = name.lower()
    if low in _IGNORED_INTERNAL_NAMES:
        return True
    if low.startswith("_"):
        return True
    return any(tok in low for tok in _BENIGN_INTERNAL_TOKENS)


@dataclass
class UnknownCall:
    function: str
    function_start: int
    address: int
    name: str | None
    expression: str
    reason: str


@dataclass
class TraceEvent:
    type: str  # input / compare / step / unknown
    function: str
    function_start: int
    address: int
    order: int = 0
    input_point: InputPoint | None = None
    compare_point: ComparePoint | None = None
    step: StepCandidate | None = None
    candidate: FunctionCandidate | None = None
    unknown: UnknownCall | None = None


@dataclass
class BuildResult:
    chains: list[TransformChain]
    steps: list[TransformStep]
    logs: list[str]
    events: list[TraceEvent] = field(default_factory=list)
    chains_by_trace: dict[str, str] = field(default_factory=dict)


def build_chains(
    view: Disassembly,
    rules: Rules,
    flows: dict[int, FunctionDataflow],
    inputs: list[InputPoint],
    input_meta: list[InputMetadata],
    compares: list[ComparePoint],
    compare_meta: list[CompareMetadata],
    extraction: ConstantExtraction,
    loops: list[DetectedLoop],
    classification: Classification,
) -> BuildResult:
    logs: list[str] = []
    events, root = _flatten_all(view, inputs, compares, classification)
    chains: list[TransformChain] = []
    all_steps: list[TransformStep] = []
    chain_by_trace: dict[str, str] = {}

    entry_by_start = {e.start: e for e in view.function_entries}
    for inp in inputs:
        local_events = events
        input_pos = _find_event(local_events, "input", input_point=inp)
        if input_pos is None:
            # Input lies in an unreachable helper (e.g. no main): flatten its
            # own function as a fallback trace.
            entry = entry_by_start.get(_function_start_for_input(inp, input_meta, view))
            if entry is not None:
                local_events, _ = _flatten_root(view, entry, inputs, compares, classification)
                input_pos = _find_event(local_events, "input", input_point=inp)
        if input_pos is None:
            logs.append(f"{inp.function}@{inp.address:#x}: 输入点不在可展开的调用路径中，跳过链生成")
            continue
        # The compare must come after the input; prefer the first compare with
        # an extracted literal, otherwise the first compare event.
        after = [(idx, ev) for idx, ev in enumerate(local_events) if idx > input_pos and ev.type == "compare"]
        if not after:
            logs.append(f"{inp.function}@{inp.address:#x}: 输入点之后未找到比较点，未生成变换链")
            continue
        chosen_idx, chosen_cmp = next(((idx, ev) for idx, ev in after if ev.compare_point and ev.compare_point.target_literal is not None), after[0])
        between = local_events[input_pos + 1 : chosen_idx]

        step_candidates: list[tuple[StepCandidate, FunctionCandidate | None]] = []
        unknown_calls: list[UnknownCall] = []
        seen_steps: set[tuple[int, int, str]] = set()
        for ev in between:
            if ev.type == "step" and ev.step is not None:
                key = (ev.step.function_start, ev.step.address, ev.step.kind)
                if key in seen_steps:
                    continue
                seen_steps.add(key)
                # Do not include transform steps that are actually outside the
                # selected compare's function and appear after the compare in
                # source order is already impossible due to slicing.
                step_candidates.append((ev.step, ev.candidate))
            elif ev.type == "unknown" and ev.unknown is not None:
                unknown_calls.append(ev.unknown)

        # Deduplicate identical unknown calls at the same site.
        uniq_unknown: list[UnknownCall] = []
        seen_unknown: set[tuple[int, str]] = set()
        for unk in unknown_calls:
            key = (unk.address, unk.name or "indirect")
            if key in seen_unknown:
                continue
            seen_unknown.add(key)
            uniq_unknown.append(unk)

        chain_index = len(chains) + 1
        chain_id = f"chain_{chain_index:04d}"
        chain_steps: list[TransformStep] = []
        for step, owner in step_candidates:
            ts = TransformStep(
                id="", chain_id=chain_id, order=len(chain_steps) + 1, address=step.address,
                kind=step.kind, operation=step.operation, operand_summary=step.operand_summary,
                operand_address=step.operand_address, loop_info=dict(step.loop_info) if step.loop_info else None,
                confidence=step.confidence, notes=step.notes,
            )
            # Keep internal inverse information on a side channel via a
            # dynamic attribute; the dataclass schema stays unchanged.
            setattr(ts, "_invertible", step.invertible)
            setattr(ts, "_meta", dict(step.metadata))
            setattr(ts, "_tables", list(step.tables))
            setattr(ts, "_algorithm", step.algorithm)
            setattr(ts, "_variant", step.variant)
            setattr(ts, "_owner_algorithm", owner.algorithm if owner else None)
            setattr(ts, "_owner_variant", owner.variant if owner else None)
            chain_steps.append(ts)
        for unk in uniq_unknown:
            ts = TransformStep(
                id="", chain_id=chain_id, order=len(chain_steps) + 1, address=unk.address,
                kind="unknown", operation=f"未解析调用 {unk.name or '（间接/函数指针）'}",
                operand_summary=unk.expression, operand_address=None, loop_info=None,
                confidence="low", notes=f"{unk.reason}；存在未解析步骤，链可能不完整",
            )
            setattr(ts, "_invertible", "unknown")
            setattr(ts, "_meta", {"unknown": True, "name": unk.name, "reason": unk.reason})
            setattr(ts, "_tables", [])
            setattr(ts, "_algorithm", None)
            setattr(ts, "_variant", None)
            setattr(ts, "_owner_algorithm", None)
            setattr(ts, "_owner_variant", None)
            chain_steps.append(ts)

        # Chain-level algorithm inference: only claim a standard algorithm
        # when every step on the traced path agrees; otherwise mark a
        # multi-stage chain (or leave None when nothing is recognised).
        alg_names = [getattr(s, "_algorithm", None) for s in chain_steps]
        non_null = {a for a in alg_names if a}
        if chain_steps and len(non_null) == 1 and all(a is not None for a in alg_names):
            detected = next(iter(non_null))
            variants = [getattr(s, "_variant", None) or getattr(s, "_owner_variant", None) for s in chain_steps]
            variant = next((v for v in variants if v), None)
        elif len(chain_steps) > 1 and non_null:
            detected = "multi_stage"
            variant = next((getattr(s, "_variant", None) for s in chain_steps if getattr(s, "_variant", None)), None)
        elif not chain_steps:
            detected = None
            variant = None
        elif non_null:
            detected = next(iter(non_null))
            variants = [getattr(s, "_variant", None) or getattr(s, "_owner_variant", None) for s in chain_steps]
            variant = next((v for v in variants if v), None)
        else:
            detected = None
            variant = None

        step_invertibles = [getattr(s, "_invertible", "unknown") for s in chain_steps]
        invertible = combine_invertible(step_invertibles) if chain_steps else "unknown"

        limitations = _build_limitations(chain_steps, detected, variant)
        confidence = min((s.confidence for s in chain_steps), key=confidence_rank) if chain_steps else "low"
        chain_name = "multi_stage" if (detected in {None, "multi_stage"} and (len(chain_steps) > 1 or detected == "multi_stage")) else (detected or "transform_chain")
        if not chain_steps:
            chain_name = "unresolved_chain"
        # Used tables: union of step tables, but keep only tables that exist.
        table_ids: list[str] = []
        for s in chain_steps:
            for tid in getattr(s, "_tables", []):
                if tid not in table_ids:
                    table_ids.append(tid)
        # Keep ids in extraction order for deterministic display.
        order_map = {t.id: i for i, t in enumerate(extraction.tables)}
        table_ids.sort(key=lambda tid: order_map.get(tid, 9999))
        notes = f"输入 {inp.id} → {chosen_cmp.compare_point.id if chosen_cmp.compare_point else '?'}；{len(chain_steps)} 步"
        if chosen_cmp.compare_point is not None and chosen_cmp.compare_point.target_literal:
            notes += f"；目标密文 {len(chosen_cmp.compare_point.target_literal) // 2} 字节"
        chain = TransformChain(
            id=chain_id, name=chain_name, input_point=inp.id,
            compare_point=chosen_cmp.compare_point.id if chosen_cmp.compare_point else "",
            steps=chain_steps, constant_tables=table_ids, detected_algorithm=detected,
            algorithm_variant=variant, is_invertible=invertible, confidence=confidence,
            limitations=limitations, notes=notes,
        )
        chains.append(chain)
        chain_by_trace[inp.id] = chain_id
        all_steps.extend(chain_steps)
        if not chain_steps:
            logs.append(f"{chain_id}: 输入到比较之间未识别到变换步骤；可能是直接比较/内联或分析失效")
        elif any(s.kind == "unknown" for s in chain_steps):
            logs.append(f"{chain_id}: 存在未解析步骤，链可能不完整（低置信度）")

    # Assign global step ids in chain order.
    for idx, step in enumerate(all_steps, 1):
        step.id = f"step_{idx:04d}"
    return BuildResult(chains=chains, steps=all_steps, logs=logs, events=events, chains_by_trace=chain_by_trace)


def _function_start_for_input(inp: InputPoint, meta: list[InputMetadata], view: Disassembly) -> int:
    for m in meta:
        if m.point_id == inp.id:
            return m.function_start
    for e in view.function_entries:
        if e.name == inp.function:
            return e.start
    return 0


def _build_limitations(steps: list[TransformStep], detected: str | None, variant: str | None) -> list[str]:
    limitations: list[str] = []
    if any(s.kind == "unknown" for s in steps):
        limitations.append("存在未解析步骤，链可能不完整")
    if any(s.loop_info and s.loop_info.get("iterations") is None for s in steps):
        limitations.append("循环次数运行时确定，请确认")
    if any(getattr(s, "_invertible", "") == "no" for s in steps):
        limitations.append("存在不可逆步骤（哈希/校验），需字典、爆破或碰撞分析；本工具不自动求解")
    if any(getattr(s, "_invertible", "") == "partial" for s in steps):
        limitations.append("存在部分可逆步骤（偶乘/普通移位/非双射表），需额外约束或人工分析")
    variant_l = (variant or "").lower()
    if any(tok in variant_l for tok in ("modified", "reduced", "custom")):
        limitations.append("识别到魔改/自定义变体，逆运算与代码骨架需按反汇编核对")
    if detected == "multi_stage":
        limitations.append("多步链按调用/地址顺序拼接，实际分支/循环次数需人工确认")
    for s in steps:
        meta = getattr(s, "_meta", {})
        if meta.get("runtime_key") or meta.get("key_source") is None and s.kind in {"xor", "feistel_round", "arx", "sbox"} and meta.get("algorithm") in {"RC4", "XTEA", "TEA", "XXTEA", "AES_CBC", "AES_ECB", "SM4"}:
            if "密钥" not in "".join(limitations) and meta.get("key_bytes") is None and meta.get("runtime_key"):
                limitations.append("密钥由运行时值生成或未能静态提取，需动态 dump / 人工确认")
    if len(steps) == 1 and steps[0].kind == "xor":
        limitations.append("未验证是否存在第二轮变换")
    if any(s.kind == "feistel_round" for s in steps) and detected == "Feistel":
        limitations.append("Feistel 为结构指纹：F 函数、轮密钥与交换顺序需人工确认")
    if detected == "base64" or any(s.kind == "encode" for s in steps):
        limitations.append("Base64 padding 策略与输入/输出方向需按反汇编确认")
    if any(s.kind == "sbox" for s in steps) and detected not in {"AES_CBC", "AES_ECB"}:
        limitations.append("S-box 逆表由字节表推导；非双射表只可部分还原")
    if len(steps) > 0 and detected not in {"XOR"} and any(s.kind == "arx" for s in steps):
        limitations.append("ARX 结构仅生成骨架，每轮常量与操作顺序需人工核对")
    return limitations


# ---------------------------------------------------------------------------
# flattening

def _find_event(events: list[TraceEvent], type_: str, *, input_point=None, compare_point=None) -> int | None:
    for idx, ev in enumerate(events):
        if ev.type != type_:
            continue
        if input_point is not None and ev.input_point is input_point:
            return idx
        if compare_point is not None and ev.compare_point is compare_point:
            return idx
    return None


def _flatten_all(
    view: Disassembly,
    inputs: list[InputPoint],
    compares: list[ComparePoint],
    classification: Classification,
) -> tuple[list[TraceEvent], int]:
    main = next((e for e in view.function_entries if e.name in {"main", "_main"}), None)
    if main is None:
        # Fall back to the entry point if it looks usable, otherwise the first
        # function that contains an input or compare.
        entry_by_start = {e.start: e for e in view.function_entries}
        anchor_entry = None
        for inp in inputs:
            anchor_entry = next((e for e in view.function_entries if e.name == inp.function), None)
            if anchor_entry:
                break
        if anchor_entry is None:
            for cmp in compares:
                anchor_entry = next((e for e in view.function_entries if e.name == cmp.function), None)
                if anchor_entry:
                    break
        main = anchor_entry or (view.function_entries[0] if view.function_entries else None)
    if main is None:
        return [], 0
    events, _ = _flatten_root(view, main, inputs, compares, classification)
    return events, main.start


_ALGO_HELPER_TOKENS = (
    "subbytes", "sub_bytes", "shiftrows", "shift_rows", "mixcolumns", "mix_columns",
    "addroundkey", "add_round_key", "xtime", "gmul", "keyexpansion", "key_expansion",
    "subword", "sub_word", "rotword", "rot_word", "rcon", "xorwithiv", "xor_with_iv",
    "invsub", "invshift", "invmix", "getsbox", "get_sbox",
)


def _is_algorithm_helper_name(name: str) -> bool:
    low = (name or "").lower()
    return any(tok in low for tok in _ALGO_HELPER_TOKENS)


def _flatten_root(
    view: Disassembly,
    root,
    inputs: list[InputPoint],
    compares: list[ComparePoint],
    classification: Classification,
) -> tuple[list[TraceEvent], int]:
    entry_by_start = {e.start: e for e in view.function_entries}
    step_map: dict[int, list[tuple[StepCandidate, FunctionCandidate]]] = {}
    function_algorithms: dict[int, set[str]] = {}
    suppressed_ranges: list[tuple[int, int, int]] = []
    for cand in classification.candidates:
        if cand.start not in entry_by_start:
            continue
        for step in cand.steps:
            step_map.setdefault(step.function_start, []).append((step, cand))
            if step.algorithm:
                function_algorithms.setdefault(step.function_start, set()).add(step.algorithm)
            info = step.loop_info or {}
            if info.get("loop_start") is not None and info.get("loop_end") is not None:
                # Calls inside an already-recognised loop (e.g. the F helper
                # called from a Feistel round loop) are internal details of
                # that step, not unresolved steps.
                suppressed_ranges.append((cand.start, int(info["loop_start"]), int(info["loop_end"])))
    input_map: dict[int, list[InputPoint]] = {}
    for inp in inputs:
        input_map.setdefault(inp.address, []).append(inp)
    compare_map: dict[int, list[ComparePoint]] = {}
    for cmp in compares:
        compare_map.setdefault(cmp.address, []).append(cmp)
    events: list[TraceEvent] = []
    order_counter = [0]

    def emit(ev: TraceEvent) -> None:
        order_counter[0] += 1
        ev.order = order_counter[0]
        events.append(ev)

    def expand(entry, stack: set[int]) -> None:
        if entry.start in stack:
            return
        stack = stack | {entry.start}
        current_algs = function_algorithms.get(entry.start, set())
        insns = view.instructions_in_range(entry.start, entry.end)
        if not insns:
            return
        addrs = [i.address for i in insns]
        local_events: dict[int, list[tuple[str, Any]]] = {}
        # Map step addresses to the nearest instruction at/after it (usually
        # the step already points at an instruction).
        for step, cand in step_map.get(entry.start, []):
            pos = bisect.bisect_left(addrs, step.address)
            addr = addrs[pos] if pos < len(addrs) else addrs[-1]
            local_events.setdefault(addr, []).append(("step", (step, cand)))
        for inp in input_map.get(entry.start, []):
            pass
        # Anchors are keyed by their own addresses; attach by nearest insn if
        # they are function-boundary pseudo addresses.
        for inp in inputs:
            if inp.function == entry.name:
                pos = bisect.bisect_left(addrs, inp.address)
                addr = addrs[pos] if pos < len(addrs) and addrs[pos] == inp.address else (addrs[pos] if pos < len(addrs) else addrs[0])
                local_events.setdefault(addr, []).append(("input", inp))
        for cmp in compares:
            if cmp.function == entry.name:
                pos = bisect.bisect_left(addrs, cmp.address)
                addr = addrs[pos] if pos < len(addrs) and addrs[pos] == cmp.address else (addrs[pos] if pos < len(addrs) else addrs[-1])
                local_events.setdefault(addr, []).append(("compare", cmp))

        for insn in insns:
            for typ, obj in local_events.get(insn.address, []):
                if typ == "input":
                    emit(TraceEvent("input", entry.name, entry.start, obj.address, input_point=obj))
                elif typ == "compare":
                    emit(TraceEvent("compare", entry.name, entry.start, obj.address, compare_point=obj))
                elif typ == "step":
                    step, cand = obj
                    emit(TraceEvent("step", entry.name, entry.start, step.address, step=step, candidate=cand))
            if not insn.is_call:
                continue
            if any(fs == entry.start and lo <= insn.address <= hi for fs, lo, hi in suppressed_ranges):
                continue
            target, name, indirect = view.call_info(insn)
            # Direct internal call?
            callee = None
            if target is not None:
                callee = entry_by_start.get(target)
            # Calls to a local alias thunk landing inside a function: use
            # function_at only if it is the function start.
            if callee is None and target is not None and not indirect:
                f = view.function_at(target)
                if f is not None and f.start == target:
                    callee = entry_by_start.get(f.start)
            if callee is not None:
                if callee.start in stack:
                    continue
                # Round primitives / key-schedule helpers are internal details
                # of the already-recognised block cipher, not chain steps.
                if _is_algorithm_helper_name(callee.name):
                    continue
                callee_algs = function_algorithms.get(callee.start, set())
                if current_algs and callee_algs and current_algs & callee_algs:
                    # Wrapper -> sub-cipher call of the same recognised
                    # algorithm; one skeleton/step covers the whole routine.
                    continue
                before = len(events)
                expand(callee, stack)
                produced = events[before:]
                if not produced and not _is_benign_internal(callee.name):
                    emit(TraceEvent("unknown", entry.name, entry.start, insn.address, unknown=UnknownCall(
                        function=entry.name, function_start=entry.start, address=insn.address,
                        name=callee.name, expression=insn.text,
                        reason=f"调用内部函数 {callee.name}（未识别到变换步骤/比较点）",
                    )))
                continue
            # Input and compare calls are anchors, never unknown calls.
            if name:
                norm = _norm(name)
                if any(norm == _norm(x) for x in _input_symbols(view, inputs)) or any(norm == _norm(x) for x in _compare_symbols(view, compares)):
                    continue
            if name and _is_libc(name):
                continue
            if name:
                # PLT/imported external function not in the whitelist.
                emit(TraceEvent("unknown", entry.name, entry.start, insn.address, unknown=UnknownCall(
                    function=entry.name, function_start=entry.start, address=insn.address,
                    name=name, expression=insn.text,
                    reason=f"外部/未解析调用 {name}（函数体不在当前二进制或未建模）",
                )))
            else:
                emit(TraceEvent("unknown", entry.name, entry.start, insn.address, unknown=UnknownCall(
                    function=entry.name, function_start=entry.start, address=insn.address,
                    name=None, expression=insn.text,
                    reason="间接调用/函数指针：目标静态未知",
                )))

    expand(root, set())
    return events, root.start


def _input_symbols(view: Disassembly, inputs: list[InputPoint]) -> list[str]:
    # The input/compare call addresses are easier to test directly; this
    # helper only provides names for the call at an anchor address.
    result: list[str] = []
    for inp in inputs:
        insn = view.by_address.get(inp.address)
        if insn is not None:
            _t, name, _i = view.call_info(insn)
            if name:
                result.append(name)
    return result


def _compare_symbols(view: Disassembly, compares: list[ComparePoint]) -> list[str]:
    result: list[str] = []
    for cmp in compares:
        insn = view.by_address.get(cmp.address)
        if insn is not None:
            _t, name, _i = view.call_info(insn)
            if name:
                result.append(name)
    return result
