"""Simplified interprocedural taint exploration and AuditPath construction.

Taint is carried through syntactic assignments and call arguments.  We do not
track returns across multiple frames, aliases, pointers, object-field maps or
branch reachability.  Every generated path keeps its caveats and confidence
rationale visible to the reviewer.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field

from ..core.model import (
    AuditPath,
    CallSite,
    EntryPoint,
    FunctionDef,
    Sink,
    TaintSource,
    confidence_rank,
)
from ..parser.base import FileAnalysis, IDENTIFIER_RE
from .callgraph import CallGraphResult
from .sanitizer_detector import SanitizerDetector
from .symbols import SymbolIndex
from .taint import Taint, merge_taints, mentions

MAX_FUNCTIONS_PER_PATH = 12
MAX_PATHS = 5000


@dataclass
class _SinkEvent:
    sink: Sink
    taint: Taint


@dataclass
class _OutEdge:
    call: CallSite
    target: str
    param_taints: dict[str, Taint]


@dataclass
class _EvalResult:
    sink_events: list[_SinkEvent] = field(default_factory=list)
    out_edges: list[_OutEdge] = field(default_factory=list)


@dataclass
class _State:
    function_id: str
    param_taints: dict[str, Taint]
    hops: list[str]
    edges: list[CallSite]


class PathBuilder:
    def __init__(
        self,
        index: SymbolIndex,
        analyses: dict[str, FileAnalysis],
        entries: list[EntryPoint],
        sources: list[TaintSource],
        sinks: list[Sink],
        callgraph: CallGraphResult,
        sanitizer_detector: SanitizerDetector,
        texts: dict[str, str],
        *,
        confidence_threshold: str = "low",
        max_paths: int = MAX_PATHS,
    ) -> None:
        self.index = index
        self.analyses = analyses
        self.entries = entries
        self.sources = sources
        self.sinks = sinks
        self.callgraph = callgraph
        self.sanitizer_detector = sanitizer_detector
        self.texts = texts
        self.confidence_threshold = confidence_threshold
        self.max_paths = max_paths
        self.truncated = False

        self.entries_by_id = {entry.id: entry for entry in entries}
        self.sources_by_id = {source.id: source for source in sources}
        self.sinks_by_id = {sink.id: sink for sink in sinks}
        self.sources_by_function: dict[str, list[TaintSource]] = defaultdict(list)
        for source in sources:
            self.sources_by_function[source.function].append(source)
        for values in self.sources_by_function.values():
            values.sort(key=lambda item: item.line)

        self.sinks_by_call: dict[str, list[Sink]] = defaultdict(list)
        self.sinks_by_line: dict[str, list[Sink]] = defaultdict(list)
        for sink in sinks:
            if sink.call_id:
                self.sinks_by_call[sink.call_id].append(sink)
            elif sink.argument:
                self.sinks_by_line[sink.function].append(sink)
        for values in self.sinks_by_line.values():
            values.sort(key=lambda item: (item.line, item.id))

        self.assignments_by_function: dict[str, list] = defaultdict(list)
        for analysis in analyses.values():
            for assignment in analysis.assignments:
                self.assignments_by_function[assignment.function_id].append(assignment)
        for values in self.assignments_by_function.values():
            values.sort(key=lambda item: item.line)

        self.calls_by_function: dict[str, list[CallSite]] = defaultdict(list)
        for analysis in analyses.values():
            for call in analysis.calls:
                self.calls_by_function[call.caller].append(call)
        for values in self.calls_by_function.values():
            values.sort(key=lambda item: (item.line, item.col, item.id))

        self.branches_by_function: dict[str, list] = defaultdict(list)
        for analysis in analyses.values():
            for branch in analysis.branches:
                self.branches_by_function[branch.function_id].append(branch)
        for values in self.branches_by_function.values():
            values.sort(key=lambda item: (item.line_start, item.line_end))

        self._can_reach_sink = self._reachability()
        self._entry_by_function: dict[str, list[EntryPoint]] = defaultdict(list)
        for entry in entries:
            self._entry_by_function[entry.function].append(entry)

    # --------------------------------------------------------------- predicates
    def _reachability(self) -> set[str]:
        reachable: set[str] = {sink.function for sink in self.sinks}
        queue = deque(reachable)
        while queue:
            function_id = queue.popleft()
            for caller in self.callgraph.reverse_callgraph.get(function_id, []):
                if caller not in reachable:
                    reachable.add(caller)
                    queue.append(caller)
        return reachable

    @staticmethod
    def _state_key(function_id: str, param_taints: dict[str, Taint]) -> tuple:
        signature = tuple(
            sorted(
                (
                    param,
                    taint.sorted_sources,
                    taint.sorted_sanitizers,
                )
                for param, taint in param_taints.items()
                if taint.is_tainted
            )
        )
        return (function_id, signature)

    # ------------------------------------------------------------------ build
    def build(self) -> list[AuditPath]:
        raw_paths: list[AuditPath] = []
        for entry in self.entries:
            if self.truncated:
                break
            if entry.function not in self._can_reach_sink:
                continue
            self._explore(entry, raw_paths)

        # De-duplicate before sorting so IDs are deterministic.
        unique: dict[tuple, AuditPath] = {}
        for path in raw_paths:
            key = (
                path.entry,
                path.source,
                path.sink,
                tuple(path.hops),
                tuple(path.edge_call_ids),
                tuple(path.control_flow),
                tuple(path.sanitizers_seen),
            )
            if key not in unique:
                unique[key] = path
        paths = list(unique.values())
        threshold = confidence_rank(self.confidence_threshold)
        paths = [
            path
            for path in paths
            if confidence_rank(path.confidence) >= threshold
        ]
        paths.sort(key=self._sort_key)
        for index, path in enumerate(paths, start=1):
            path.id = f"path-{index:04d}"
        return paths

    def _sort_key(self, path: AuditPath) -> tuple:
        entry = self.entries_by_id.get(path.entry)
        source = self.sources_by_id.get(path.source)
        sink = self.sinks_by_id.get(path.sink)
        return (
            entry.file if entry else "",
            entry.line if entry else 0,
            source.file if source else "",
            source.line if source else 0,
            sink.file if sink else "",
            sink.line if sink else 0,
            -confidence_rank(path.confidence),
            tuple(path.hops),
        )

    def _explore(self, entry: EntryPoint, output: list[AuditPath]) -> None:
        root = self.index.functions.get(entry.function)
        if root is None:
            return
        queue: deque[_State] = deque(
            [_State(function_id=entry.function, param_taints={}, hops=[entry.function], edges=[])]
        )
        visited: set[tuple] = set()
        states = 0
        while queue:
            if self.truncated:
                return
            state = queue.popleft()
            states += 1
            if states > 6000:
                self.truncated = True
                return
            key = self._state_key(state.function_id, state.param_taints)
            if key in visited:
                continue
            visited.add(key)
            function = self.index.functions.get(state.function_id)
            if function is None:
                continue
            try:
                result = self._evaluate_function(function, state.param_taints)
            except Exception:
                # A malformed syntactic edge must not abort the audit; it
                # simply contributes no path from this state.
                continue
            for event in result.sink_events:
                self._emit_path(entry, state, event, output)
                if self.truncated:
                    return
            for edge in result.out_edges:
                if edge.target not in self._can_reach_sink:
                    continue
                if edge.target in state.hops:
                    # Cycle: boundary marker in the call tree; do not create an
                    # infinite taint walk.
                    continue
                if len(state.hops) >= MAX_FUNCTIONS_PER_PATH:
                    continue
                queue.append(
                    _State(
                        function_id=edge.target,
                        param_taints=edge.param_taints,
                        hops=[*state.hops, edge.target],
                        edges=[*state.edges, edge.call],
                    )
                )

    # ------------------------------------------------------------- evaluation
    def _evaluate_function(
        self, function: FunctionDef, param_taints: dict[str, Taint]
    ) -> _EvalResult:
        result = _EvalResult()
        env: dict[str, Taint] = {}
        for param, taint in param_taints.items():
            if not taint.is_tainted:
                continue
            for identifier in IDENTIFIER_RE.findall(param):
                env[identifier] = env.get(identifier, Taint.empty()).merged(taint)
        events: list[tuple[int, int, int, object]] = []
        for assignment in self.assignments_by_function.get(function.id, []):
            events.append((assignment.line, 0, 0, assignment))
        for call in self.calls_by_function.get(function.id, []):
            events.append((call.line, 1, call.col, call))
        for sink in self.sinks_by_line.get(function.id, []):
            events.append((sink.line, 2, 0, sink))
        events.sort(key=lambda item: (item[0], item[1], item[2]))

        for line, kind, _order, event in events:
            if kind == 0:
                assignment = event
                taint = self._expression_taint(
                    function, assignment.rhs, env, line
                )
                if not taint.is_tainted:
                    continue
                for name in assignment.lhs_names:
                    env[name] = env.get(name, Taint.empty()).merged(taint)
                continue
            if kind == 2:
                sink = event
                if not isinstance(sink, Sink):
                    continue
                expression = sink.argument
                taint = self._expression_taint(function, expression, env, line)
                if taint.is_tainted:
                    result.sink_events.append(_SinkEvent(sink=sink, taint=taint))
                continue
            call = event
            if not isinstance(call, CallSite):
                continue
            arg_taints = [
                self._expression_taint(function, arg, env, line)
                for arg in call.args
            ]
            args_taint = merge_taints(arg_taints)
            for sink in self.sinks_by_call.get(call.id, []):
                if args_taint.is_tainted:
                    result.sink_events.append(_SinkEvent(sink=sink, taint=args_taint))
            target = self.index.functions.get(call.callee_resolved or "")
            if target is None or call.is_dynamic:
                continue
            mapping = self._map_param_taints(target, arg_taints, call.args)
            result.out_edges.append(
                _OutEdge(call=call, target=target.id, param_taints=mapping)
            )
        return result

    def _expression_taint(
        self,
        function: FunctionDef,
        expression: str,
        env: dict[str, Taint],
        line: int,
    ) -> Taint:
        taint = mentions(expression, env)
        for source in self.sources_by_function.get(function.id, []):
            if source.line <= line and source.expression and source.expression in expression:
                taint = taint.with_source(source.id)
        if taint.is_tainted:
            names = self.sanitizer_detector.names_text(expression, function.language)
            if names:
                taint = taint.with_sanitizers(names)
        return taint

    def _map_param_taints(
        self,
        target: FunctionDef,
        arg_taints: list[Taint],
        arg_texts: list[str],
    ) -> dict[str, Taint]:
        params = list(target.params)
        if (
            target.kind == "method"
            and target.language == "py"
            and params
            and params[0] in {"self", "cls"}
        ):
            params = params[1:]
        mapping: dict[str, Taint] = {}
        for index, taint in enumerate(arg_taints):
            if not taint.is_tainted:
                continue
            text = arg_texts[index] if index < len(arg_texts) else ""
            keyword = re.match(r"\s*([A-Za-z_]\w*)\s*=(?!=)", text)
            if keyword and keyword.group(1) in params:
                name = keyword.group(1)
            elif index < len(params):
                name = params[index]
            else:
                continue
            mapping[name] = mapping.get(name, Taint.empty()).merged(taint)
        return mapping

    # ------------------------------------------------------------- path record
    def _emit_path(
        self,
        entry: EntryPoint,
        state: _State,
        event: _SinkEvent,
        output: list[AuditPath],
    ) -> None:
        if self.truncated:
            return
        sink = event.sink
        source_lookup = self.sources_by_id
        for source_id in sorted(event.taint.sources):
            source = source_lookup.get(source_id)
            if source is None:
                continue
            if len(output) >= self.max_paths:
                self.truncated = True
                return
            control_flow, control_sites, exception_branch = self._branch_context(
                state, source, sink
            )
            sanitizers = set(event.taint.sanitizers)
            confidence, basis = self._confidence_and_risks(
                entry,
                state,
                source,
                sink,
                control_flow,
                exception_branch,
                sanitizers,
            )
            risks = self._risks(
                entry,
                state,
                source,
                sink,
                control_flow,
                exception_branch,
                sanitizers,
            )
            path = AuditPath(
                id="",
                entry=entry.id,
                source=source.id,
                sink=sink.id,
                hops=list(state.hops),
                control_flow=control_flow,
                sanitizers_seen=sorted(sanitizers),
                confidence=confidence,
                false_positive_risks=risks,
                snippet=self._snippet(source, sink, state),
                explanation=self._explanation(
                    entry,
                    source,
                    sink,
                    state,
                    confidence,
                    basis,
                    sanitizers,
                    control_flow,
                ),
                control_flow_lines=sorted({int(site["line"]) for site in control_sites}),
                control_flow_sites=control_sites,
                edge_call_ids=[call.id for call in state.edges],
            )
            output.append(path)

    def _branch_context(
        self, state: _State, source: TaintSource, sink: Sink
    ) -> tuple[list[str], list[dict[str, object]], bool]:
        key_lines: dict[str, set[int]] = defaultdict(set)
        key_lines[source.function].add(source.line)
        key_lines[sink.function].add(sink.line)
        for index, call in enumerate(state.edges):
            if index < len(state.hops):
                key_lines[state.hops[index]].add(call.line)
        conditions: list[str] = []
        sites: list[dict[str, object]] = []
        seen: set[tuple[str, int, str]] = set()
        exception = False
        for function_id in state.hops:
            required = key_lines.get(function_id, set())
            if not required:
                continue
            function = self.index.functions.get(function_id)
            file = function.file if function is not None else ""
            for branch in self.branches_by_function.get(function_id, []):
                if not any(
                    branch.line_start <= line <= branch.line_end for line in required
                ):
                    continue
                marker = (function_id, branch.line_start, branch.condition)
                if marker in seen:
                    continue
                seen.add(marker)
                conditions.append(branch.condition)
                sites.append(
                    {
                        "file": file,
                        "line": branch.line_start,
                        "function": function_id,
                        "condition": branch.condition,
                        "is_exception": branch.is_exception,
                    }
                )
                if branch.is_exception:
                    exception = True
        return conditions, sites, exception

    def _confidence_and_risks(
        self,
        entry: EntryPoint,
        state: _State,
        source: TaintSource,
        sink: Sink,
        control_flow: list[str],
        exception_branch: bool,
        taint_sanitizers: set[str],
    ) -> tuple[str, list[str]]:
        level = 3
        reasons: list[str] = []
        hops = len(state.hops)
        if hops >= 5:
            level = min(level, 1)
            reasons.append(f"调用层数较深（{hops} 个函数）")
        elif hops >= 3:
            level = min(level, 2)
            reasons.append(f"经过 {hops - 1} 层调用")
        elif hops == 2:
            reasons.append("入口直接传递到下一层，未检测到额外中间层")
        else:
            reasons.append("入口函数内直接到达 sink")

        if taint_sanitizers:
            level = min(level, 2)
            reasons.append("路径上检测到疑似净化函数")
        if control_flow:
            level = min(level, 2)
            reasons.append("经过条件分支")
        if exception_branch:
            level = min(level, 1)
            reasons.append("sink 位于 try/catch 或异常处理区间")
        if entry.confidence == "low":
            # A low-confidence entry keeps the path at medium rather than
            # discarding otherwise concrete flow; the caveat is recorded in
            # false_positive_risks.  (Acceptance: a sanitized direct-PHP path
            # is still "medium", not hidden as low.)
            level = min(level, 2)
            reasons.append("入口置信度低")
        elif entry.confidence == "medium":
            level = min(level, 2)
            reasons.append("入口置信度中等")
        if sink.severity == "info":
            reasons.append("sink 严重度为 info")
        level = max(1, min(3, level))
        return {3: "high", 2: "medium", 1: "low"}[level], reasons

    def _risks(
        self,
        entry: EntryPoint,
        state: _State,
        source: TaintSource,
        sink: Sink,
        control_flow: list[str],
        exception_branch: bool,
        sanitizers: set[str],
    ) -> list[str]:
        risks = [
            "未做别名分析和指针分析",
            "跨函数跟踪深度有限（仅沿调用边简单传递参数污点，未完整跟踪返回值/对象字段）",
            "sink 参数可能被运行时校验或上层框架过滤",
        ]
        if control_flow:
            risks.append("分支可达性未分析（control_flow 仅提示经过的判断点）")
        if sanitizers:
            risks.append(
                "已检测到净化函数：" + ", ".join(sorted(sanitizers)) + "（按名称匹配，未验证调用上下文与参数位置）"
            )
        if exception_branch:
            risks.append("sink 位于 try/catch 或异常处理区间，可能不可达")
        if entry.confidence != "high":
            risks.append(f"入口置信度为 {entry.confidence}")
        if len(state.hops) >= 4:
            risks.append("跨函数跟踪层数较深，中间返回值未完整跟踪")
        return risks

    def _snippet(
        self, source: TaintSource, sink: Sink, state: _State
    ) -> str:
        pieces: list[str] = []
        source_line = self._line(source.file, source.line)
        if source_line:
            pieces.append(f"# source ({source.file}:{source.line})\n{source_line}")
        sink_line = self._line(sink.file, sink.line)
        if sink_line:
            pieces.append(f"# sink ({sink.file}:{sink.line})\n{sink_line}")
        if not pieces:
            pieces.append(f"{source.expression} -> {sink.call_expr}")
        return "\n".join(pieces)[:1600]

    def _line(self, file: str, line: int) -> str:
        text = self.texts.get(file, "")
        lines = text.splitlines()
        if 1 <= line <= len(lines):
            return lines[line - 1].strip()[:300]
        return ""

    def _explanation(
        self,
        entry: EntryPoint,
        source: TaintSource,
        sink: Sink,
        state: _State,
        confidence: str,
        basis: list[str],
        sanitizers: set[str],
        control_flow: list[str],
    ) -> str:
        hops = " → ".join(
            self.index.functions[function_id].name
            for function_id in state.hops
            if function_id in self.index.functions
        )
        parts = [
            f"入口「{entry.route}」({entry.kind}) 的输入表达式 {source.expression} 位于 {source.file}:{source.line}，",
            f"沿 {hops} 到达 {sink.file}:{sink.line} 的 {sink.call_expr}（{sink.category}）。",
        ]
        if sanitizers:
            parts.append("检测到疑似净化：" + ", ".join(sorted(sanitizers)) + "；仍保留路径供人工复核。")
        if control_flow:
            parts.append("经过分支：" + "；".join(control_flow[:6]) + "。")
        parts.append(f"置信度 {confidence}：" + "；".join(basis) + "。")
        return "".join(parts)
