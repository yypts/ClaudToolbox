"""Path diagram tree: entry -> source -> call chain -> sink."""
from __future__ import annotations

from ..core.model import ProjectGraph
from .tree_renderer import CallTreeNode, short


def build_path_tree(graph: ProjectGraph, path_id: str) -> CallTreeNode:
    path = graph.path_by_id(path_id)
    if path is None:
        return CallTreeNode(title="未选择路径", kind="unresolved")
    entry = next((item for item in graph.entries if item.id == path.entry), None)
    source = next((item for item in graph.sources if item.id == path.source), None)
    sink = next((item for item in graph.sinks if item.id == path.sink), None)
    if entry is None or source is None or sink is None:
        return CallTreeNode(title="路径引用不完整", kind="unresolved", path_id=path.id)
    entry_function = graph.functions.get(entry.function)
    root = CallTreeNode(
        title=f"[ENTRY] {entry.route}",
        detail=(
            f"{entry_function.qualified_name} · {entry_function.file}:{entry_function.line_start}"
            if entry_function is not None
            else f"{entry.file}:{entry.line}"
        ),
        kind="entry",
        function_id=entry.function,
        entry_id=entry.id,
        file=entry.file,
        line=entry.line,
        notes=f"{entry.kind}/{entry.framework} · 置信度 {path.confidence}",
        path_id=path.id,
        source_id=source.id,
        sink_id=sink.id,
        entry_ids=[entry.id],
    )
    source_node = CallTreeNode(
        title=f"[SOURCE] {short(source.expression, 120)}",
        detail=f"{source.kind} · {source.file}:{source.line}",
        kind="source",
        function_id=source.function,
        file=source.file,
        line=source.line,
        path_id=path.id,
        source_id=source.id,
    )
    root.children = [source_node]
    if path.sanitizers_seen:
        for name in path.sanitizers_seen:
            source_node.children.append(
                CallTreeNode(
                    title=f"✓ {name}",
                    detail="疑似净化函数（按名称匹配）",
                    kind="sanitizer",
                    sanitizer_names=[name],
                    path_id=path.id,
                )
            )
    chain_parent = source_node
    chain = path.hops[1:] if len(path.hops) > 1 else []
    for function_id in chain:
        function = graph.functions.get(function_id)
        if function is None:
            continue
        hop = CallTreeNode(
            title=short(function.qualified_name or function.name),
            detail=f"{function.file}:{function.line_start}",
            kind="hop",
            function_id=function.id,
            file=function.file,
            line=function.line_start,
            path_id=path.id,
            notes=f"hop · {path.confidence}",
        )
        chain_parent.children.append(hop)
        chain_parent = hop
    sink_node = CallTreeNode(
        title=f"⚠ {short(sink.call_expr, 140)}",
        detail=f"{sink.category} · {sink.file}:{sink.line} · {sink.severity}",
        kind="sink",
        function_id=sink.function,
        call_id=sink.call_id,
        file=sink.file,
        line=sink.line,
        sink_labels=[f"{sink.category}:{sink.severity}"],
        path_id=path.id,
        sink_id=sink.id,
        notes=f"source in {source.function}; sink in {sink.function}",
    )
    chain_parent.children.append(sink_node)
    return root


def render_path_ascii(graph: ProjectGraph, path_id: str) -> str:
    from .tree_renderer import render_tree_ascii

    return render_tree_ascii(build_path_tree(graph, path_id))


__all__ = ["build_path_tree", "render_path_ascii"]
