"""Control-flow summary rendering for a selected audit path.

The summary lists the branch conditions that enclose the source/call/sink lines
used by the path.  It is not a reachability or path-sensitivity analysis.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.model import ProjectGraph


@dataclass(frozen=True)
class CFLine:
    depth: int
    text: str
    kind: str = "summary"  # entry/source/branch/exception/sink/sanitizer/chain/summary


def _clip(text: str, limit: int = 180) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def build_control_flow(graph: ProjectGraph, path_id: str) -> list[CFLine]:
    path = graph.path_by_id(path_id)
    if path is None:
        return [CFLine(0, "未选择路径", "summary")]
    entry = next((item for item in graph.entries if item.id == path.entry), None)
    source = next((item for item in graph.sources if item.id == path.source), None)
    sink = next((item for item in graph.sinks if item.id == path.sink), None)
    if entry is None or source is None or sink is None:
        return [CFLine(0, "路径引用不完整", "summary")]
    lines: list[CFLine] = [
        CFLine(0, f"[Entry] {entry.route}", "entry"),
        CFLine(1, f"[Source] {_clip(source.expression)}  ·  {source.kind}", "source"),
    ]
    depth = 2
    if path.control_flow:
        for condition in path.control_flow:
            is_exception = condition.lstrip().startswith(("try", "catch", "except"))
            marker = "    ← 异常处理分支" if is_exception else "    ← 分支"
            if not is_exception:
                marker += "（可达性未分析）"
            lines.append(
                CFLine(
                    depth,
                    _clip(condition) + marker,
                    "exception" if is_exception else "branch",
                )
            )
            depth += 1
    lines.append(
        CFLine(
            depth,
            f"⚠ {_clip(sink.call_expr, 150)}    [{sink.category}/{sink.severity}]",
            "sink",
        )
    )
    names = [
        graph.functions[function_id].name
        for function_id in path.hops
        if function_id in graph.functions
    ]
    lines.append(CFLine(0, "路径函数: " + " → ".join(names), "chain"))
    if not path.control_flow:
        lines.append(CFLine(0, "未检测到路径相关的 if/switch/try 判断点。", "summary"))
    for sanitizer in path.sanitizers_seen:
        lines.append(CFLine(0, f"✓ {sanitizer}（疑似净化，按名称匹配）", "sanitizer"))
    lines.append(
        CFLine(
            0,
            "注：只提示路径经过的判断点；不做分支可达性或路径敏感分析。",
            "summary",
        )
    )
    return lines


def render_control_flow_ascii(graph: ProjectGraph, path_id: str) -> str:
    rendered: list[str] = []
    for line in build_control_flow(graph, path_id):
        if line.depth <= 0:
            rendered.append(line.text)
        else:
            rendered.append("  " * (line.depth - 1) + "└─ " + line.text)
    return "\n".join(rendered)


__all__ = ["CFLine", "build_control_flow", "render_control_flow_ascii"]
