"""Coarse-grained interprocedural taint orchestration and path generation.

The fixed point is intentionally bounded and context-insensitive: tainted
arguments are merged into callee entry parameters, tainted return values are
merged back at call sites.  Every result that relies on this is marked with
the ``跨函数传播为粗粒度`` limitation.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone

from ..core.binary_loader import LoadedBinary, detect_packer_hints
from ..core.config import AppConfig
from ..core.disasm_engine import DisasmEngine
from ..core.model import (
    AnalysisResult,
    FunctionInfo,
    PropagationStep,
    TaintPath,
    TaintSink,
    confidence_rank,
)
from ..core.rules import RulesBundle
from .confidence import limitations_for, score_confidence
from .propagation import CallEffect, FunctionRunResult, PropagationEngine
from .sink_detect import SinkHit, hit_to_sink
from .source_detect import SourceDetectionResult, SourceSite, detect_sources
from .state import TaintLabel, append_step, apply_flag, prefer_label
from .symexec import ABIProfile, callee_param_location

MAX_CROSS_DEPTH = 4


@dataclass
class HitRecord:
    hit: SinkHit
    function_id: str
    function_name: str


@dataclass
class PreparedPath:
    record: HitRecord
    label: TaintLabel
    confidence: str
    limitations: list[str]
    steps: list[PropagationStep]
    snippet: str
    explanation: str
    chain: list[str]
    branches: list[str]
    offset: int | None


def _dedupe_messages(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


class TaintAnalyzer:
    def __init__(
        self,
        loaded: LoadedBinary,
        disasm: DisasmEngine,
        functions: list[FunctionInfo],
        rules: RulesBundle,
        config: AppConfig,
    ) -> None:
        self.loaded = loaded
        self.disasm = disasm
        self.functions = functions
        self.rules = rules
        self.config = config
        self.info = loaded.info
        self.arch = self.info.arch  # type: ignore[attr-defined]
        self.bits = self.info.bits  # type: ignore[attr-defined]
        self.abi: ABIProfile = rules.abi(self.arch)
        self.func_by_id = {f.id: f for f in functions}
        self.func_by_addr = {f.address: f for f in functions}
        self.logs: list[str] = []
        self.warnings: list[str] = []

    # ------------------------------------------------------------------
    def analyze(self) -> AnalysisResult:
        self.logs.append(f"[load] {self.info.file_type} {self.arch} {self.bits}-bit, sha256={self.info.sha256[:16]}…")
        # Packer/SMC warning only; no unpacking or bypass is attempted.
        hints = detect_packer_hints(self.loaded, self.rules.packer_hints or {})
        for hint in hints:
            if hint not in self.info.warnings:  # type: ignore[attr-defined]
                self.info.warnings.append(hint)  # type: ignore[attr-defined]
            self.warnings.append(hint)
            self.logs.append("[warn] " + hint)
        for w in getattr(self.info, "warnings", []):
            if w not in self.warnings:
                self.warnings.append(w)
                if not hints or w not in hints:
                    self.logs.append("[warn] " + w)

        # Input source detection.
        self.logs.append("[source] 基于规则识别输入函数与 syscall 输入源…")
        src_result = detect_sources(self.loaded, self.disasm, self.functions, self.rules)
        for line in src_result.logs:
            self.logs.append("[source] " + line)
        for warning in src_result.warnings:
            self.warnings.append(warning)
            self.logs.append("[warn] " + warning)
        for site in src_result.sites:
            if site.source.notes:
                self.logs.append(f"[source] {site.source.id}: {site.source.notes}")
        for src in src_result.sources:
            func = self.func_by_id.get(src.function)
            if func is not None:
                func.has_source = True

        # Choose analyzed functions (bounded).
        analyzed = self._select_functions(src_result)
        analyzed_ids = {f.id for f in analyzed}
        if len(analyzed) < len([f for f in self.functions if f.size > 0]):
            self.warnings.append(
                f"二进制包含超过配置上限的函数；本次仅分析 {len(analyzed)} 个（max_functions={self.config.max_functions}），可能漏报"
            )

        entry_seeds: dict[str, dict[int, dict[tuple, TaintLabel]]] = {}
        callee_returns: dict[str, dict[tuple, TaintLabel]] = {}
        hit_records: dict[tuple, HitRecord] = {}
        cross_warned = False
        converged = False
        rounds_run = 0
        max_rounds = max(1, int(self.config.max_rounds))
        for round_idx in range(max_rounds):
            rounds_run = round_idx + 1
            engine = PropagationEngine(
                self.loaded,
                self.disasm,
                self.functions,
                self.rules,
                src_result,
                self.config,
                analyzed_ids=analyzed_ids,
                callee_returns={fid: list(vals.values())[:128] for fid, vals in callee_returns.items()},
            )
            new_seeds: dict[str, dict[int, dict[tuple, TaintLabel]]] = {}
            new_returns: dict[str, dict[tuple, TaintLabel]] = {}
            for func in analyzed:
                seeds = {
                    pidx: list(labels.values())
                    for pidx, labels in entry_seeds.get(func.id, {}).items()
                }
                run = engine.run_function(func, seeds)
                for warning in run.warnings:
                    clean = warning.split("::", 1)[-1]
                    if clean not in self.warnings:
                        self.warnings.append(clean)
                    self.logs.append("[warn] " + clean)
                for hit in run.sink_hits:
                    key = (func.id, hit.kind, hit.address, hit.tainted_operand, hit.label.key())
                    rec = HitRecord(hit=hit, function_id=func.id, function_name=func.name)
                    existing = hit_records.get(key)
                    if existing is None or len(hit.label.trace) > len(existing.hit.label.trace):
                        hit_records[key] = rec
                # Callee seeds from call arguments.
                for effect in run.call_effects:
                    for arg_idx, labels in effect.arg_labels.items():
                        for label in labels:
                            nl = self._enter_callee(label, func, effect, arg_idx, round_idx)
                            if nl is None:
                                if not cross_warned:
                                    self.warnings.append(
                                        "跨函数调用深度/调用链达到上限，部分跨函数传播被截断（粗粒度固定点）"
                                    )
                                    cross_warned = True
                                continue
                            bucket = new_seeds.setdefault(effect.callee_id, {}).setdefault(arg_idx, {})
                            k = nl.key()
                            bucket[k] = prefer_label(bucket.get(k, nl), nl)
                # Return value summary.
                for label in run.return_labels:
                    bucket = new_returns.setdefault(func.id, {})
                    k = label.key()
                    bucket[k] = prefer_label(bucket.get(k, label), label)
            # Merge new seeds and return summaries; detect changes.
            changed = False
            for fid, pidx_map in new_seeds.items():
                for pidx, bucket in pidx_map.items():
                    target = entry_seeds.setdefault(fid, {}).setdefault(pidx, {})
                    for k, label in bucket.items():
                        if k not in target:
                            target[k] = label
                            changed = True
            for fid, bucket in new_returns.items():
                target = callee_returns.setdefault(fid, {})
                for k, label in bucket.items():
                    if k not in target:
                        target[k] = label
                        changed = True
                if len(target) > 256:
                    # Bound summaries per function; keep the highest confidence.
                    kept = sorted(
                        target.items(), key=lambda kv: (-confidence_rank(kv[1].confidence), kv[1].cross_count, len(kv[1].trace))
                    )[:256]
                    target = dict(kept)
                    callee_returns[fid] = target
            if not changed:
                converged = True
                break
        if not converged:
            self.warnings.append(
                f"跨函数固定点迭代达到上限 {max_rounds} 轮，结果可能不完整；存在递归/调用链过长或状态爆炸风险"
            )
        self.logs.append(f"[propagate] 完成 {rounds_run} 轮粗粒度传播，候选 sink 命中 {len(hit_records)} 个")

        prepared = self._prepare_paths(list(hit_records.values()), src_result)
        max_paths = max(1, int(self.config.max_paths))
        if len(prepared) > max_paths:
            prepared.sort(key=lambda p: (-confidence_rank(p.confidence), p.record.function_name, p.record.hit.address, p.offset if p.offset is not None else -1))
            prepared = prepared[:max_paths]
            self.warnings.append(f"路径数量达到上限（TaintPath max_paths={max_paths}），其余路径被截断；可提高上限后重新分析")
        prepared.sort(key=lambda p: (p.record.function_name, p.record.hit.address, p.record.hit.kind, p.label.source_id, p.offset if p.offset is not None else -1, tuple(p.chain)))

        sinks: list[TaintSink] = []
        paths: list[TaintPath] = []
        for idx, p in enumerate(prepared, 1):
            sink_id = f"sink_{idx:04d}"
            path_id = f"path_{idx:04d}"
            sink = hit_to_sink(p.record.hit, sink_id, p.record.function_id, p.confidence)
            sinks.append(sink)
            paths.append(
                TaintPath(
                    id=path_id,
                    source=p.label.source_id,
                    sink=sink_id,
                    steps=p.steps,
                    function_chain=p.chain,
                    branch_summary=p.branches,
                    offset=p.offset,
                    confidence=p.confidence,
                    limitations=p.limitations,
                    explanation=p.explanation,
                    snippet=p.snippet,
                    source_module="static",
                )
            )
        for sink in sinks:
            func = self.func_by_id.get(sink.function)
            if func is not None:
                func.has_sink = True
        if paths:
            self.logs.append(f"[result] 生成 {len(sinks)} 个 sink 与 {len(paths)} 条 TaintPath")
        else:
            self.logs.append("[result] 未发现从输入源到已识别 sink 的静态传播路径")

        warnings = _dedupe_messages([*getattr(self.info, "warnings", []), *self.warnings])
        logs = _dedupe_messages(self.logs)
        return AnalysisResult(
            binary=self.info,  # type: ignore[arg-type]
            functions=self.functions,
            sources=src_result.sources,
            sinks=sinks,
            paths=paths,
            warnings=warnings,
            logs=logs,
            generated_at=datetime.now(timezone.utc).isoformat(),
        )

    # ------------------------------------------------------------------
    def _select_functions(self, src_result: SourceDetectionResult) -> list[FunctionInfo]:
        all_funcs = [f for f in self.functions if f.size > 0]
        limit = max(1, int(self.config.max_functions))
        if len(all_funcs) <= limit:
            return all_funcs
        priority_ids: list[str] = []
        source_ids = {s.source.function for s in src_result.sites}
        # BFS over the call graph starting from source functions, main/entry,
        # and exported functions.
        queue: list[FunctionInfo] = [f for f in all_funcs if f.id in source_ids]
        queue += [f for f in all_funcs if f.name in ("main", "_main", "entry", "_start") and f not in queue]
        queue += [f for f in all_funcs if f.is_exported and f not in queue][:20]
        seen: set[str] = set()
        name_to_funcs: dict[str, list[FunctionInfo]] = {}
        for f in all_funcs:
            name_to_funcs.setdefault(f.name, []).append(f)
        while queue and len(priority_ids) < limit:
            f = queue.pop(0)
            if f.id in seen:
                continue
            seen.add(f.id)
            priority_ids.append(f.id)
            for name in f.calls:
                for callee in name_to_funcs.get(name, []):
                    if callee.id not in seen:
                        queue.append(callee)
            for name in f.called_by:
                for caller in name_to_funcs.get(name, []):
                    if caller.id not in seen:
                        queue.append(caller)
        if len(priority_ids) < limit:
            for f in all_funcs:
                if f.id not in seen:
                    priority_ids.append(f.id)
                    seen.add(f.id)
                    if len(priority_ids) >= limit:
                        break
        selected_ids = set(priority_ids[:limit])
        return [f for f in all_funcs if f.id in selected_ids]

    def _enter_callee(
        self,
        label: TaintLabel,
        caller: FunctionInfo,
        effect: CallEffect,
        arg_idx: int,
        round_idx: int,
    ) -> TaintLabel | None:
        if label.cross_count >= MAX_CROSS_DEPTH or len(label.chain) >= 8:
            return None
        callee = self.func_by_id.get(effect.callee_id)
        if callee is None:
            return None
        chain = list(label.chain) or [caller.name]
        if not chain or chain[-1] != callee.name:
            chain.append(callee.name)
        nl = replace(label, chain=tuple(chain), cross_count=label.cross_count + 1, depth=label.depth + 1)
        nl = apply_flag(nl, "cross_func")
        loc_kind, loc_val = callee_param_location(self.abi, arg_idx, self.bits)
        if loc_kind == "reg":
            location = f"reg:{loc_val}"
        else:
            location = f"stack:arg{arg_idx}+0x{int(loc_val):x}"
        step = PropagationStep(
            address=effect.callsite_addr,
            mnemonic="call",
            op_str=effect.instruction,
            effect=f"调用 {callee.name}：将第 {arg_idx} 个参数的污点传入被调函数（粗粒度跨函数）",
            location=location,
            offset_delta=0,
            confidence=nl.confidence,
        )
        nl = append_step(nl, step, max(8, int(self.config.max_propagation_depth)))
        return nl

    # ------------------------------------------------------------------
    def _prepare_paths(self, records: list[HitRecord], src_result: SourceDetectionResult) -> list[PreparedPath]:
        source_by_id = {s.source.id: s.source for s in src_result.sites}
        prepared: list[PreparedPath] = []
        for rec in records:
            hit = rec.hit
            label = hit.label
            for flag in hit.extra_flags:
                label = apply_flag(label, flag)
            source = source_by_id.get(label.source_id)
            if source is None:
                continue
            offset = hit.offset
            conf = score_confidence(label, source.confidence, hit.kind, offset, source.kind)
            limits = limitations_for(label, hit.kind, offset, source.kind)
            steps = list(label.trace)
            sink_step = PropagationStep(
                address=hit.address,
                mnemonic="sink",
                op_str=hit.instruction,
                effect=f"到达 sink [{hit.kind}]：{hit.tainted_operand}；{hit.detail}",
                location=hit.tainted_operand,
                offset_delta=0,
                confidence=conf,
            )
            if not steps or steps[-1].address != hit.address or steps[-1].mnemonic != "sink":
                steps.append(sink_step)
            chain = list(label.chain) or [rec.function_name]
            if not chain:
                chain = [rec.function_name]
            branches = list(label.branches)
            snippet = self._make_snippet(steps)
            explanation = self._make_explanation(rec, source, label, offset, conf, steps, chain)
            prepared.append(
                PreparedPath(
                    record=rec,
                    label=label,
                    confidence=conf,
                    limitations=limits,
                    steps=steps,
                    snippet=snippet,
                    explanation=explanation,
                    chain=chain,
                    branches=branches,
                    offset=offset,
                )
            )
        return prepared

    @staticmethod
    def _make_snippet(steps: list[PropagationStep], max_lines: int = 18) -> str:
        lines: list[str] = []
        for st in steps:
            if st.mnemonic == "source":
                line = f"0x{st.address:x}: <source> {st.op_str}  # {st.effect}"
            elif st.mnemonic == "sink":
                line = f"0x{st.address:x}: <sink> {st.op_str}  # {st.effect}"
            elif st.mnemonic == "call":
                line = f"0x{st.address:x}: {st.op_str}  # {st.effect}"
            else:
                line = f"0x{st.address:x}: {st.mnemonic} {st.op_str}  # {st.effect}"
            lines.append(line)
        if len(lines) > max_lines:
            lines = lines[:6] + ["  ... (中间步骤省略) ..."] + lines[-(max_lines - 7):]
        snippet = "\n".join(lines)
        if len(snippet) > 2400:
            snippet = snippet[:2390] + "\n… (截断)"
        return snippet

    @staticmethod
    def _make_explanation(
        rec: HitRecord,
        source,
        label: TaintLabel,
        offset: int | None,
        confidence: str,
        steps: list[PropagationStep],
        chain: list[str],
    ) -> str:
        chain_text = " -> ".join(chain)
        if offset is not None:
            offset_text = f"输入第 {offset} 字节（偏移 +0x{offset:x}）"
        else:
            offset_text = "输入字节偏移无法由静态常量计算"
        branches_text = f"经过 {len(label.branches)} 个条件分支" if label.branches else "未经过条件分支记录"
        return (
            f"输入源 {source.id}（{source.kind}，{source.call_expr}）的污点经 {len(steps)} 个记录步骤"
            f"在函数链 {chain_text} 中传播，到达 0x{rec.hit.address:x} 的 `{rec.hit.instruction}`，"
            f"命中 {rec.hit.kind}（{rec.hit.tainted_operand}）。{offset_text}；{branches_text}；"
            f"置信度 {confidence}。限制：{'；'.join(limitations_for(label, rec.hit.kind, offset, source.kind))}。"
            "该结论仅说明静态可控性，不判断可利用性，不包含 exploit、libc 偏移或 ROP 链。"
        )


def run_static_analysis(
    loaded: LoadedBinary,
    disasm: DisasmEngine,
    functions: list[FunctionInfo],
    rules: RulesBundle,
    config: AppConfig,
) -> AnalysisResult:
    return TaintAnalyzer(loaded, disasm, functions, rules, config).analyze()
