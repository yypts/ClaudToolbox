"""Function-level call graph construction with explicit unresolved boundaries."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..core.model import CallSite
from ..parser.base import FileAnalysis
from .symbols import SymbolIndex


@dataclass
class CallGraphResult:
    callgraph: dict[str, list[str]] = field(default_factory=dict)
    reverse_callgraph: dict[str, list[str]] = field(default_factory=dict)
    unresolved: list[CallSite] = field(default_factory=list)
    cycles: list[list[str]] = field(default_factory=list)
    module_hints: int = 0


class CallGraphBuilder:
    def __init__(
        self, index: SymbolIndex, analyses: dict[str, FileAnalysis]
    ) -> None:
        self.index = index
        self.analyses = analyses

    def build(self) -> CallGraphResult:
        self.index.prepare_imports()
        functions = self.index.functions
        callgraph: dict[str, list[str]] = {function_id: [] for function_id in functions}
        reverse: dict[str, list[str]] = {function_id: [] for function_id in functions}
        unresolved: list[CallSite] = []
        for file, analysis in self.analyses.items():
            for call in analysis.calls:
                caller = functions.get(call.caller)
                if caller is None:
                    unresolved.append(call)
                    call.resolution_note = call.resolution_note or "caller 未解析"
                    continue
                call.module_hint = self.index.module_hint_for(file, call)
                target, note = self.index.resolve_call(call, caller)
                call.callee_resolved = target
                call.resolution_note = note
                if target is None:
                    unresolved.append(call)
                    continue
                if target not in functions:
                    call.callee_resolved = None
                    call.resolution_note = f"解析到项目外或不存在的函数 {target}"
                    unresolved.append(call)
                    continue
                if target not in callgraph[call.caller]:
                    callgraph[call.caller].append(target)
                if call.caller not in reverse[target]:
                    reverse[target].append(call.caller)
        for values in callgraph.values():
            values.sort()
        for values in reverse.values():
            values.sort()
        unresolved.sort(key=lambda call: (call.file, call.line, call.callee_name))
        cycles = self._find_cycles(callgraph)
        return CallGraphResult(
            callgraph=callgraph,
            reverse_callgraph=reverse,
            unresolved=unresolved,
            cycles=cycles,
            module_hints=sum(1 for analysis in self.analyses.values() for call in analysis.calls if call.module_hint),
        )

    def _find_cycles(self, callgraph: dict[str, list[str]]) -> list[list[str]]:
        """Return a small sample of strongly connected components (SCCs)."""

        index = 0
        stack: list[str] = []
        on_stack: set[str] = set()
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        components: list[list[str]] = []

        def visit(node: str) -> None:
            nonlocal index
            indices[node] = index
            lowlink[node] = index
            index += 1
            stack.append(node)
            on_stack.add(node)
            for target in callgraph.get(node, []):
                if target not in indices:
                    visit(target)
                    lowlink[node] = min(lowlink[node], lowlink[target])
                elif target in on_stack:
                    lowlink[node] = min(lowlink[node], indices[target])
            if lowlink[node] == indices[node]:
                component: list[str] = []
                while True:
                    item = stack.pop()
                    on_stack.discard(item)
                    component.append(item)
                    if item == node:
                        break
                if len(component) > 1:
                    components.append(sorted(component))

        for node in sorted(callgraph):
            if node not in indices:
                visit(node)
        components.sort(key=lambda values: (-len(values), values[0]))
        return components[:50]
