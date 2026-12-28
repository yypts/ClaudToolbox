"""Pure-text call-tree structures used by the UI and ASCII helpers."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..core.model import CallSite, FunctionDef, ProjectGraph


@dataclass
class CallTreeNode:
    title: str
    detail: str = ""
    kind: str = "function"  # entry / function / sink / dynamic / unresolved / cycle / truncated
    function_id: str | None = None
    entry_id: str | None = None
    call_id: str | None = None
    file: str = ""
    line: int = 0
    unresolved: bool = False
    is_dynamic: bool = False
    cycle: bool = False
    truncated: bool = False
    sink_labels: list[str] = field(default_factory=list)
    sanitizer_names: list[str] = field(default_factory=list)
    entry_ids: list[str] = field(default_factory=list)
    notes: str = ""
    path_id: str = ""
    source_id: str = ""
    sink_id: str = ""
    children: list["CallTreeNode"] = field(default_factory=list)


def short(text: str, limit: int = 100) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


_short = short


def _sanitizers(graph: ProjectGraph, call: CallSite) -> list[str]:
    names: list[str] = []
    for rule in graph.sanitizers:
        for pattern in rule.patterns:
            if re.search(pattern, call.expression) or re.search(pattern, call.callee_simple or ""):
                name = call.callee_simple or call.expression
                if name and name not in names:
                    names.append(name)
                break
    return names


def _sink_labels(graph: ProjectGraph, call_id: str) -> list[str]:
    return [
        f"{sink.category}:{sink.name}"
        for sink in graph.sinks
        if sink.call_id == call_id
    ]


def _entry_ids_by_function(graph: ProjectGraph) -> dict[str, list[str]]:
    # Low-confidence universal exports (exported_handler/direct_php) are kept
    # in the entry table but do not clutter every call-tree function with an
    # "ENTRY" badge; route/main/middleware/CLI entries remain marked.
    grouped: dict[str, list[str]] = {}
    for entry in graph.entries:
        if entry.kind in {"exported_handler", "direct_php"}:
            continue
        grouped.setdefault(entry.function, []).append(entry.id)
    return grouped


def _function_node(
    graph: ProjectGraph,
    function: FunctionDef,
    *,
    kind: str = "function",
    call: CallSite | None = None,
    active: set[str],
    depth: int,
    max_depth: int,
    max_children: int,
    entry_by_function: dict[str, list[str]],
    sink_labels: list[str] | None = None,
    sanitizer_names: list[str] | None = None,
    call_count: int = 1,
    line_override: int = 0,
    call_id: str | None = None,
) -> CallTreeNode:
    node = CallTreeNode(
        title=short(function.qualified_name or function.name),
        detail=f"{function.file}:{function.line_start}",
        kind=kind,
        function_id=function.id,
        call_id=call_id or (call.id if call else None),
        file=function.file,
        line=line_override or function.line_start,
        sink_labels=list(sink_labels or []),
        sanitizer_names=list(sanitizer_names or []),
        entry_ids=list(entry_by_function.get(function.id, [])),
        notes=f"×{call_count}" if call_count > 1 else "",
    )
    if function.id in active:
        node.kind = "cycle"
        node.cycle = True
        node.notes = "↻ 循环调用，已在此边界停止展开"
        return node
    if kind == "function" and function.enclosing_class:
        node.detail = f"{function.file}:{function.line_start} · {function.enclosing_class}"
    # Build child call nodes grouped by resolved target; unresolved calls stay
    # individual boundaries grouped by call expression.
    group_keys: list[tuple] = []
    groups: dict[tuple, list[CallSite]] = {}
    for call in graph.calls:
        if call.caller != function.id:
            continue
        if call.callee_resolved:
            key = ("resolved", call.callee_resolved)
        else:
            key = ("boundary", call.id)
        if key not in groups:
            groups[key] = []
            group_keys.append(key)
        groups[key].append(call)
    if not group_keys:
        return node
    if depth >= max_depth:
        node.truncated = True
        node.children.append(
            CallTreeNode(
                title="… (达到调用树深度上限)",
                detail="路径可能继续；请从入口节点重新聚焦或使用源码/未解析面板",
                kind="truncated",
                truncated=True,
            )
        )
        return node
    active = set(active)
    active.add(function.id)
    children: list[CallTreeNode] = []
    for key in group_keys[:max_children]:
        calls = groups[key]
        call = calls[0]
        labels: list[str] = []
        sanitizer_names: list[str] = []
        for item in calls:
            for label in _sink_labels(graph, item.id):
                if label not in labels:
                    labels.append(label)
            for name in _sanitizers(graph, item):
                if name not in sanitizer_names:
                    sanitizer_names.append(name)
        if key[0] == "resolved":
            target = graph.functions.get(key[1])
            if target is None:
                continue
            child = _function_node(
                graph,
                target,
                kind="function",
                call=call,
                active=active,
                depth=depth + 1,
                max_depth=max_depth,
                max_children=max_children,
                entry_by_function=entry_by_function,
                sink_labels=labels,
                sanitizer_names=sanitizer_names,
                call_count=len(calls),
                call_id=call.id,
            )
            child.detail = f"{target.file}:{call.line}"
            children.append(child)
            continue
        # Unresolved / dynamic / direct sink boundary.
        kind = "unresolved"
        if labels:
            kind = "sink"
        elif call.is_dynamic:
            kind = "dynamic"
        elif sanitizer_names:
            kind = "function"
        node_title = short(call.expression or call.callee_name)
        child = CallTreeNode(
            title=node_title,
            detail=f"{call.file}:{call.line}",
            kind=kind,
            call_id=call.id,
            file=call.file,
            line=call.line,
            unresolved=not bool(call.callee_resolved),
            is_dynamic=bool(call.is_dynamic),
            sink_labels=labels,
            sanitizer_names=sanitizer_names,
            notes=_short(call.resolution_note, 100) if not labels else "",
        )
        children.append(child)
    if len(group_keys) > max_children:
        children.append(
            CallTreeNode(
                title=f"… (还有 {len(group_keys) - max_children} 组调用未显示)",
                kind="truncated",
                truncated=True,
            )
        )
    node.children = children
    return node


def build_entry_call_tree(
    graph: ProjectGraph,
    entry_id: str,
    *,
    max_depth: int = 10,
    max_children: int = 60,
) -> CallTreeNode:
    entry = next((item for item in graph.entries if item.id == entry_id), None)
    if entry is None:
        return CallTreeNode(
            title="未选择入口",
            detail="选择左侧或右上入口后显示调用树",
            kind="unresolved",
        )
    function = graph.functions.get(entry.function)
    if function is None:
        return CallTreeNode(
            title=entry.route,
            detail=f"{entry.file}:{entry.line}",
            kind="entry",
            entry_id=entry.id,
            file=entry.file,
            line=entry.line,
            unresolved=True,
        )
    entry_by_function = _entry_ids_by_function(graph)
    root = CallTreeNode(
        title=f"[ENTRY] {entry.route}",
        detail=f"{function.qualified_name} · {function.file}:{function.line_start}",
        kind="entry",
        function_id=function.id,
        entry_id=entry.id,
        file=entry.file,
        line=entry.line,
        notes=f"{entry.kind}/{entry.framework} · {entry.confidence}",
        entry_ids=list(entry_by_function.get(function.id, [])),
    )
    root.children = []
    # Use the same recursive builder for calls, but keep the entry root's own
    # header label (root kind is entry).
    nested = _function_node(
        graph,
        function,
        kind="function",
        active=set(),
        depth=0,
        max_depth=max_depth,
        max_children=max_children,
        entry_by_function=entry_by_function,
    )
    root.children = nested.children
    # Root-level markers: sinks/sanitizers attached to the function are in the
    # children; do not duplicate.  Show entry ids already in root notes.
    return root


def build_reverse_tree(
    graph: ProjectGraph,
    sink_id: str,
    *,
    max_depth: int = 10,
    max_children: int = 60,
) -> CallTreeNode:
    sink = next((item for item in graph.sinks if item.id == sink_id), None)
    if sink is None:
        return CallTreeNode(title="未选择 sink", kind="unresolved")
    function = graph.functions.get(sink.function)
    if function is None:
        return CallTreeNode(title=sink.name, detail=f"{sink.file}:{sink.line}", kind="sink")
    entry_by_function = _entry_ids_by_function(graph)

    def expand(
        function_id: str,
        active: set[str],
        depth: int,
        via_call: str = "",
    ) -> CallTreeNode:
        fn = graph.functions.get(function_id)
        if fn is None:
            return CallTreeNode(title="未解析函数", kind="unresolved")
        node = CallTreeNode(
            title=short(fn.qualified_name or fn.name),
            detail=f"{fn.file}:{fn.line_start}",
            kind="function",
            function_id=fn.id,
            entry_ids=list(entry_by_function.get(fn.id, [])),
        )
        if fn.id in active:
            node.kind = "cycle"
            node.cycle = True
            node.notes = "↻ 循环调用"
            return node
        if depth >= max_depth:
            node.truncated = True
            node.children.append(
                CallTreeNode(
                    title="… (达到反向调用树深度上限)",
                    kind="truncated",
                    truncated=True,
                )
            )
            return node
        active = set(active)
        active.add(fn.id)
        callers = graph.reverse_callgraph.get(fn.id, [])
        for caller_id in callers[:max_children]:
            child = expand(caller_id, active, depth + 1, via_call=fn.id)
            child.detail += f" · caller of {fn.name}"
            node.children.append(child)
        if len(callers) > max_children:
            node.children.append(
                CallTreeNode(
                    title=f"… (还有 {len(callers) - max_children} 个调用者)",
                    kind="truncated",
                    truncated=True,
                )
            )
        return node

    root = CallTreeNode(
        title=f"[SINK] {sink.name}",
        detail=f"{sink.file}:{sink.line} · {sink.category}",
        kind="sink",
        function_id=sink.function,
        call_id=sink.call_id,
        file=sink.file,
        line=sink.line,
        sink_labels=[sink.category],
        entry_ids=list(entry_by_function.get(sink.function, [])),
        children=[],
    )
    callers = graph.reverse_callgraph.get(sink.function, [])
    active = {sink.function}
    for caller_id in callers[:max_children]:
        root.children.append(expand(caller_id, active, 1))
    if len(callers) > max_children:
        root.children.append(
            CallTreeNode(
                title=f"… (还有 {len(callers) - max_children} 个调用者)",
                kind="truncated",
                truncated=True,
            )
        )
    return root


def marker_text(node: CallTreeNode) -> str:
    parts: list[str] = []
    if node.cycle:
        parts.append("↻")
    if node.is_dynamic:
        parts.append("dynamic")
    if node.kind == "unresolved":
        parts.append("unresolved")
    for label in node.sink_labels:
        parts.append("⚠ " + label)
    for name in node.sanitizer_names:
        parts.append("✓ " + name)
    if node.entry_ids and node.kind not in {"entry"}:
        parts.append("ENTRY")
    return " ".join(parts)


def node_text(node: CallTreeNode) -> str:
    text = node.title
    if node.detail:
        text += f" ({node.detail})"
    markers = marker_text(node)
    if markers:
        text += "  " + markers
    if node.notes:
        text += "  · " + node.notes
    return text


def render_tree_ascii(root: CallTreeNode, max_depth: int = 10) -> str:
    lines: list[str] = []

    def walk(node: CallTreeNode, prefix: str, is_last: bool, is_root: bool, depth: int) -> None:
        connector = "" if is_root else ("└─ " if is_last else "├─ ")
        lines.append(prefix + connector + node_text(node))
        if depth >= max_depth:
            if node.children:
                lines.append(prefix + ("   " if is_last else "│  ") + "└─ … (还有调用未显示)")
            return
        children = node.children
        for index, child in enumerate(children):
            child_prefix = prefix if is_root else prefix + ("   " if is_last else "│  ")
            walk(child, child_prefix, index == len(children) - 1, False, depth + 1)

    walk(root, "", True, True, 0)
    return "\n".join(lines)


__all__ = [
    "CallTreeNode",
    "build_entry_call_tree",
    "build_reverse_tree",
    "marker_text",
    "node_text",
    "short",
    "render_tree_ascii",
]
