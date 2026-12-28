"""Optional angr symbolic-execution enhancement.

angr is NOT imported at module import time.  It is loaded only when the user
explicitly runs this enhancement.  No target process is started: angr's
symbolic executor explores a SimState, and angr is never asked to execute the
target natively (no full_init_state / Unicorn / native process).
"""
from __future__ import annotations

import importlib.util
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..core.config import AppConfig
from ..core.model import AnalysisResult, PropagationStep, TaintPath, TaintSink, TaintSource

UNAVAILABLE_MESSAGE = "angr 不可用，仅使用静态传播模式"


def angr_available() -> bool:
    try:
        return importlib.util.find_spec("angr") is not None
    except (ValueError, ImportError, AttributeError):
        try:
            import angr  # type: ignore  # noqa: F401

            return True
        except Exception:
            return False


@dataclass
class AngrResult:
    status: str = "unavailable"  # ok | unavailable | cancelled | timeout | error
    message: str = UNAVAILABLE_MESSAGE
    paths: list[TaintPath] = field(default_factory=list)
    extra_sources: list[TaintSource] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    elapsed: float = 0.0
    steps: int = 0
    truncated: bool = False


@dataclass
class _HitRecord:
    sink_ids: list[str]
    sink_addr: int
    source_tags: list[str]


def _merge_unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def merge_angr_result(static: AnalysisResult, angr_result: AngrResult) -> AnalysisResult:
    """Return a combined result without modifying the cached static result."""
    sources = list(static.sources)
    by_source = {s.id: s for s in sources}
    for extra in angr_result.extra_sources:
        if extra.id not in by_source:
            sources.append(extra)
            by_source[extra.id] = extra
    paths = list(static.paths) + [p for p in angr_result.paths if p.id not in {x.id for x in static.paths}]
    return AnalysisResult(
        binary=static.binary,
        functions=list(static.functions),
        sources=sources,
        sinks=list(static.sinks),
        paths=paths,
        warnings=list(static.warnings),
        logs=list(static.logs),
        analyzer_version=static.analyzer_version,
        generated_at=static.generated_at,
    )


def run_angr_enhancement(
    path: str,
    static_result: AnalysisResult,
    config: AppConfig,
    *,
    cancel_event: threading.Event | None = None,
    log_cb: Callable[[str], None] | None = None,
) -> AngrResult:
    """Best-effort symbolic reachability of static sink addresses via angr.

    The result is deliberately conservative: angr proves that a static sink
    address is reachable after a source hook materialised symbolic bytes, but
    this module does not claim a precise byte-level dependency proof.
    """
    result = AngrResult()
    cancel_event = cancel_event or threading.Event()
    start_time = time.monotonic()

    def log(message: str) -> None:
        line = "[angr] " + message
        result.logs.append(line)
        if log_cb is not None:
            try:
                log_cb(line)
            except Exception:
                pass

    log("检查 angr 可用性（仅显式启用时导入，不启动目标进程）")
    if not angr_available():
        result.status = "unavailable"
        result.message = UNAVAILABLE_MESSAGE
        log(UNAVAILABLE_MESSAGE)
        return result
    try:
        import angr  # type: ignore
        import claripy  # type: ignore
    except Exception as exc:  # pragma: no cover - depends on optional install
        result.status = "unavailable"
        result.message = f"{UNAVAILABLE_MESSAGE}（导入失败: {exc}）"
        log(result.message)
        return result
    result.message = ""

    if not static_result.sinks:
        result.status = "ok"
        result.message = "静态分析没有识别到 sink，angr 没有探索目标；静态结果不受影响"
        log(result.message)
        result.elapsed = time.monotonic() - start_time
        return result

    cancel = cancel_event
    timeout = max(1.0, float(config.angr_timeout))
    max_steps = max(1, int(config.angr_max_steps))
    max_states = max(1, int(config.angr_max_states))
    max_paths = max(1, int(config.angr_max_paths))
    deadline = start_time + timeout

    try:
        log("加载 angr.Project(auto_load_libs=False)，仅做符号执行，不运行目标进程")
        project = angr.Project(path, auto_load_libs=False)
        info = static_result.binary
        try:
            mapped_base = int(project.loader.main_object.mapped_base)
            rebase_delta = mapped_base - int(info.image_base or 0)
        except Exception:
            rebase_delta = 0

        def rebase(addr: int) -> int:
            return int(addr) + rebase_delta

        hits: list[_HitRecord] = []
        pending_hits: list[tuple[int, list[str]]] = []
        source_tags_global: list[str] = []
        sym_counter = [0]

        static_sources = list(static_result.sources)
        sinks_by_addr: dict[int, list[TaintSink]] = {}
        for sink in static_result.sinks:
            sinks_by_addr.setdefault(int(sink.address), []).append(sink)

        def drain_pending() -> None:
            """Turn SimProcedure sink-hook callbacks into hit records."""
            batch = pending_hits[:]
            pending_hits.clear()
            for runtime_addr, tags in batch:
                static_addr = int(runtime_addr) - rebase_delta
                for sink in sinks_by_addr.get(static_addr, []):
                    hits.append(_HitRecord([sink.id], static_addr, list(tags) or ["unknown"]))
                    if len(hits) >= max_paths:
                        break

        def match_source_id(return_addr: int) -> str:
            for src in static_sources:
                if 0 <= return_addr - rebase(src.address) <= 16:
                    return src.id
            return f"angr_src_{return_addr:x}"

        def source_tag_for(proc_self) -> str:
            try:
                ret = int(getattr(proc_self, "return_address", 0) or 0)
            except Exception:
                ret = 0
            return match_source_id(ret)

        def record_source(state, tag: str) -> None:
            try:
                tags = tuple(state.globals.get("angr_sources", ()))
                if tag not in tags:
                    state.globals["angr_sources"] = tags + (tag,)
                source_tags_global.append(tag)
            except Exception:
                pass

        def fill_symbolic(proc_self, buf, count: int | None, tag: str) -> int:
            state = proc_self.state
            try:
                if state.solver.symbolic(buf):
                    log(f"0x{proc_self.addr:x}: 目标缓冲区指针为符号值，无法物化符号输入，跳过该调用")
                    return 0
                addr = int(state.solver.eval(buf))
            except Exception:
                return 0
            if count is None:
                count = 128
            n = max(0, min(int(count), 256))
            if n <= 0:
                return 0
            sym_counter[0] += 1
            prefix = f"angr_{sym_counter[0]}_{tag}_{int(proc_self.addr):x}"
            try:
                data = [state.solver.BVS(f"{prefix}_{i:03d}", 8) for i in range(n)]
                concat = data[0] if len(data) == 1 else state.solver.Concat(*data)
                state.memory.store(addr, concat)
                record_source(state, tag)
                return n
            except Exception as exc:
                log(f"符号化缓冲区失败: {exc}")
                return 0

        def eval_int(proc_self, value) -> int | None:
            try:
                return int(proc_self.state.solver.eval(value))
            except Exception:
                return None

        class _ReadProc(angr.SimProcedure):
            def run(self, fd, buf, count):
                n = eval_int(self, count)
                tag = source_tag_for(self)
                written = fill_symbolic(self, buf, n, tag)
                return written

        class _RecvProc(angr.SimProcedure):
            def run(self, fd, buf, length, flags):
                n = eval_int(self, length)
                tag = source_tag_for(self)
                return fill_symbolic(self, buf, n, tag)

        class _RecvfromProc(angr.SimProcedure):
            def run(self, fd, buf, length, flags, addr, addrlen):
                n = eval_int(self, length)
                tag = source_tag_for(self)
                return fill_symbolic(self, buf, n, tag)

        class _GetsProc(angr.SimProcedure):
            def run(self, buf):
                tag = source_tag_for(self)
                fill_symbolic(self, buf, 256, tag)
                return buf

        class _FgetsProc(angr.SimProcedure):
            def run(self, buf, size, stream):
                n = eval_int(self, size)
                tag = source_tag_for(self)
                fill_symbolic(self, buf, (n - 1) if n and n > 0 else 255, tag)
                return buf

        class _FreadProc(angr.SimProcedure):
            def run(self, ptr, size, nmemb, stream):
                s = eval_int(self, size)
                n = eval_int(self, nmemb)
                tag = source_tag_for(self)
                total = s * n if s is not None and n is not None else 128
                fill_symbolic(self, ptr, total, tag)
                return nmemb

        class _ScanfProc(angr.SimProcedure):
            def run(self, fmt):
                state = self.state
                tag = source_tag_for(self)
                target = None
                try:
                    arch = info.arch
                    target = state.regs.rsi if arch == "x86_64" else state.regs.x1 if arch == "aarch64" else state.regs.r1 if arch == "arm" else state.regs.a1 if arch in ("mips", "riscv") else None
                    if arch == "x86":
                        esp = state.solver.eval(state.regs.esp)
                        target = state.memory.load(esp + 8, 4, endness=project.arch.memory_endness)
                except Exception:
                    target = None
                if target is not None:
                    tag = source_tag_for(self)
                    fill_symbolic(self, target, 128, tag)
                return 1

        hook_map = {
            "read": _ReadProc,
            "recv": _RecvProc,
            "recvfrom": _RecvfromProc,
            "gets": _GetsProc,
            "fgets": _FgetsProc,
            "fread": _FreadProc,
            "scanf": _ScanfProc,
            "__isoc99_scanf": _ScanfProc,
            "__isoc23_scanf": _ScanfProc,
        }
        source_names: list[str] = []
        for src in static_sources:
            if src.call_expr.startswith("syscall"):
                continue
            name = src.call_expr.split("(", 1)[0].strip()
            if name in hook_map and name not in source_names:
                source_names.append(name)
        hooked_any = False
        for name in source_names:
            try:
                project.hook_symbol(name, hook_map[name]())
                log(f"已挂钩输入函数符号 {name}（符号化缓冲区，不执行真实函数）")
                hooked_any = True
            except Exception as exc:
                log(f"挂钩输入符号 {name} 失败，相关 angr 路径可能缺失: {exc}")
        if not hooked_any:
            log("没有可挂钩的输入函数（如仅有 syscall 输入源）；angr 增强无法符号化输入，静态结果仍可用")
            result.status = "ok"
            result.message = "angr 已启用，但没有可挂钩的输入函数；未生成 angr 结果，静态结果不受影响"
            result.elapsed = time.monotonic() - start_time
            return result

        class _SinkProc(angr.SimProcedure):
            def __init__(self, addr: int, sinks: list[TaintSink]):
                super().__init__()
                self._sink_addr = addr
                self._sink_ids = [s.id for s in sinks]

            def run(self):
                try:
                    state = self.state
                    tags = tuple(state.globals.get("angr_sources", ()))
                    pending_hits.append((self.addr, list(tags)))
                    state.globals["angr_sink_hit"] = True
                except Exception:
                    pass
                return 0

        for addr in sorted(sinks_by_addr):
            try:
                project.hook(rebase(addr), _SinkProc(addr, sinks_by_addr[addr]), replace=True)
            except Exception as exc:
                log(f"挂钩 sink 地址 0x{addr:x} 失败: {exc}")

        main_func = next((f for f in static_result.functions if f.name in ("main", "_main")), None)
        start_addr = rebase(main_func.address) if main_func is not None else rebase(int(info.entry_point or 0))
        if start_addr == 0:
            start_addr = int(project.entry)
        log(f"从 {'main' if main_func else 'entry'} 0x{start_addr:x} 创建 call_state（不运行目标进程）")
        options = set()
        for opt_name in ("ZERO_FILL_UNCONSTRAINED_MEMORY", "ZERO_FILL_UNCONSTRAINED_REGISTERS"):
            opt = getattr(angr.options, opt_name, None)
            if opt is not None:
                options.add(opt)
        try:
            state = project.factory.call_state(start_addr, add_options=options)
        except Exception:
            state = project.factory.blank_state(addr=start_addr, add_options=options)
        simgr = project.factory.simgr(state)
        log("开始符号执行探索")
        step_count = 0
        timed_out = False
        cancelled = False
        truncated = False
        while simgr.active and step_count < max_steps and len(hits) < max_paths:
            if cancel.is_set():
                cancelled = True
                break
            if time.monotonic() > deadline:
                timed_out = True
                break
            try:
                simgr.step()
            except Exception as exc:
                drain_pending()
                log(f"符号执行步进错误（已保留此前命中）: {exc}")
                break
            step_count += 1
            # Sink hooks run inside simgr.step(); convert their callbacks now.
            drain_pending()
            # Drop states that already reached a sink (the hook set a flag).
            try:
                kept = []
                for st in simgr.active:
                    try:
                        if st.globals.get("angr_sink_hit"):
                            continue
                    except Exception:
                        pass
                    kept.append(st)
                if len(kept) > max_states:
                    truncated = True
                    kept = kept[:max_states]
                simgr.stashes["active"] = kept
            except Exception:
                pass
        result.steps = step_count
        result.truncated = truncated
        if cancelled:
            result.status = "cancelled"
            result.message = "用户中止 angr 探索；静态传播结果不受影响"
        elif timed_out:
            result.status = "timeout"
            result.message = f"angr 在 {timeout:g}s 超时后中止；静态传播结果不受影响"
        elif step_count >= max_steps:
            result.status = "ok"
            result.truncated = True
            result.message = f"angr 达到步数上限 {max_steps} 后停止；静态传播结果不受影响"
        else:
            result.status = "ok"
            result.message = f"angr 探索完成：{step_count} 步"

        # Convert hits to TaintPaths parallel to, never replacing, static paths.
        seen_pairs: set[tuple[str, str]] = set()
        extra_sources: dict[str, TaintSource] = {}
        angr_paths: list[TaintPath] = []
        for hit in hits:
            for sink_id in hit.sink_ids:
                sink = next((s for s in static_result.sinks if s.id == sink_id), None)
                if sink is None:
                    continue
                for tag in hit.source_tags[:2]:
                    pair = (sink_id, tag)
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    src = static_result.source_by_id(tag)
                    matched_static_source = src is not None
                    if src is None:
                        src = TaintSource(
                            id=tag,
                            kind="angr_symbolic_input",
                            function=sink.function,
                            address=sink.address,
                            call_expr="angr 符号化输入缓冲区",
                            target_buffer="symbolic memory",
                            buffer_size=None,
                            confidence="low",
                            notes="angr 增强在运行时符号化的输入，未匹配到静态输入源",
                        )
                        extra_sources[tag] = src
                    static_path = next(
                        (p for p in static_result.paths if p.sink == sink_id and p.source == tag),
                        None,
                    )
                    chain = list(static_path.function_chain) if static_path else []
                    if not chain:
                        sfunc = next((f for f in static_result.functions if f.id == sink.function), None)
                        pfunc = next((f for f in static_result.functions if f.id == src.function), None)
                        if pfunc is not None and sfunc is not None and pfunc.name != sfunc.name:
                            chain = [pfunc.name, sfunc.name]
                        elif sfunc is not None:
                            chain = [sfunc.name]
                        else:
                            chain = [src.function]
                    offset = static_path.offset if static_path is not None else None
                    conf = "medium" if static_path is not None and matched_static_source and offset is not None else "low"
                    limitations = [
                        "angr 结果为符号执行可达性近似：仅证明符号输入下可达该静态 sink 地址，未精确证明输入字节到 sink 的数据依赖",
                        "angr 探索受步数/状态数/超时限制，可能遗漏路径；未建模全部库函数与系统调用",
                        "仅说明静态可控性，不判断可利用性，不生成 exploit、libc 偏移或 ROP 链",
                    ]
                    if not matched_static_source:
                        limitations.insert(0, "angr 命中未匹配到静态输入源，来源标签为粗粒度 angr 标记")
                    if offset is None:
                        limitations.insert(0, "字节偏移无法对应到静态分析的来源偏移")
                    if result.truncated:
                        limitations.append("angr 探索触发状态数/步数截断，结果不完整")
                    steps = [
                        PropagationStep(
                            address=hit.sink_addr,
                            mnemonic="angr",
                            op_str=sink.instruction,
                            effect="angr 符号执行在符号化输入后到达该 sink 地址（仅可达性，不替代静态传播）",
                            location=sink.tainted_operand,
                            offset_delta=0,
                            confidence=conf,
                        )
                    ]
                    angr_paths.append(
                        TaintPath(
                            id=f"angr_path_{len(angr_paths) + 1:04d}",
                            source=src.id,
                            sink=sink.id,
                            steps=steps,
                            function_chain=chain,
                            branch_summary=["angr 符号执行路径（未导出具体分支约束）"],
                            offset=offset,
                            confidence=conf,
                            limitations=limitations,
                            explanation=(
                                f"angr 可选增强：在符号化输入后，符号执行到达 0x{sink.address:x} 的 {sink.instruction} "
                                f"（静态 sink {sink.id}，类型 {sink.kind}，来源 {src.id}）。该结果与静态传播结果并列展示，"
                                "不覆盖静态结果；仅说明符号可达性，不判断可利用性。"
                            ),
                            snippet=(
                                f"# angr symbolic execution (no target process was launched)\n"
                                f"{sink.address:#x}: {sink.instruction}  # sink {sink.id} [{sink.kind}]\n"
                                f"source={src.id}  steps_explored={step_count}"
                            ),
                            source_module="angr",
                        )
                    )
                    if len(angr_paths) >= max_paths:
                        break
                if len(angr_paths) >= max_paths:
                    break
            if len(angr_paths) >= max_paths:
                break
        if len(angr_paths) >= max_paths:
            result.truncated = True
            log(f"angr 结果达到路径上限 {max_paths}")
        result.paths = angr_paths
        result.extra_sources = list(extra_sources.values())
        if not result.message:
            result.message = "angr 探索完成"
        if result.status in ("ok", "cancelled", "timeout"):
            result.message = f"{result.message}；生成 {len(angr_paths)} 条 angr 结果"
        log(result.message)
        if not angr_paths:
            log("angr 未到达任何已挂钩的静态 sink 地址（可能被路径约束、未解析函数或步数上限阻挡）")
    except Exception as exc:  # pragma: no cover - optional dependency
        result.status = "error"
        result.message = f"angr 增强运行失败（静态结果不受影响）: {type(exc).__name__}: {exc}"
        log(result.message)
    result.elapsed = time.monotonic() - start_time
    return result
