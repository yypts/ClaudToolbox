"""UI-independent audit workbench controller and plain-text renderers.

All scan orchestration, filtering, selection state and text rendering live
here so the CustomTkinter GUI stays a thin view and logic can be tested
headlessly (no Textual / Rich dependency).
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

from .core.config import Config
from .core.model import (
    AuditPath,
    EntryPoint,
    ProjectGraph,
    Sink,
    confidence_rank,
    severity_rank,
)
from .core.project import ProjectBuilder
from .parser.treesitter_parser import TreeSitterParser
from .render.cf_renderer import render_control_flow_ascii
from .render.path_renderer import build_path_tree
from .render.tree_renderer import CallTreeNode, build_entry_call_tree, build_reverse_tree

HELP_TEXT = (
    "/open <目录>   打开并扫描项目（也可直接输入路径）\n"
    "/mode auto|treesitter|fallback   切换解析模式并重扫\n"
    "/refresh       使用当前模式和缓存重新扫描\n"
    "/rules <文字>  打开规则速查并搜索\n"
    "/copy          复制当前路径摘要\n"
    "/help          显示本帮助\n"
    "/quit          退出\n"
    "Ctrl+R 刷新 · Ctrl+C 复制 · Ctrl+Q 退出"
)

CALLGRAPH_CAPTION = "调用图（选中入口 → 调用链；Sink 显示反向调用者）"
PATH_TREE_CAPTION = "路径图（入口 → source → 调用链 → sink）"

_MARKER_PRIORITY = {
    "sink": 6, "source": 5, "sanitizer": 4, "branch": 3, "entry": 2, "target": 1,
}

SEVERITY_COLORS = {
    "critical": "#f87171", "high": "#fb923c", "medium": "#fbbf24",
    "low": "#60a5fa", "info": "#94a3b8",
}
CONFIDENCE_COLORS = {"high": "#4ade80", "medium": "#fbbf24", "low": "#fb7185"}


def truncate_middle(text: str, limit: int = 40) -> str:
    text = str(text)
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    left = (limit - 1) // 2
    right = limit - 1 - left
    return text[:left] + "…" + text[-right:]


def compact_location(file: str, line: int, limit: int = 44) -> str:
    return truncate_middle(f"{file}:{line}", limit)


def callgraph_label_text(node: CallTreeNode) -> str:
    title = node.title if len(node.title) <= 100 else node.title[:97] + "..."
    parts = [title]
    if node.detail:
        parts.append(truncate_middle(node.detail, 72))
    if node.cycle:
        parts.append("↻ 循环调用")
    if node.is_dynamic:
        parts.append("dynamic")
    for label in node.sink_labels:
        parts.append("⚠ " + label)
    for name in node.sanitizer_names:
        parts.append("✓ " + name)
    if node.kind == "unresolved" and not node.sink_labels:
        parts.append("unresolved")
    if node.entry_ids and node.kind != "entry":
        parts.append("ENTRY")
    if node.notes:
        parts.append("· " + truncate_middle(node.notes, 60))
    return "  ".join(parts)


def flatten_tree(node: CallTreeNode) -> list[tuple[int, CallTreeNode, str]]:
    rows: list[tuple[int, CallTreeNode, str]] = []

    def walk(current: CallTreeNode, depth: int) -> None:
        rows.append((depth, current, callgraph_label_text(current)))
        for child in current.children:
            walk(child, depth + 1)

    walk(node, 0)
    return rows


class AuditController:
    """State + view text for the audit workbench."""

    def __init__(
        self,
        project_path: str | Path | None = None,
        config: Config | None = None,
        mode: str | None = None,
    ) -> None:
        self.config = config or Config.load()
        self._initial_path = str(project_path) if project_path is not None else None
        self.mode_override = mode
        self.project: ProjectGraph | None = None
        self.registry = None
        self.current_root: str | None = None
        self.scan_in_progress = False
        self.progress_text = "就绪"
        self.status_mode_label = "未加载"
        self.status_node = "未选择"
        self.status_confidence = "—"
        self.copy_feedback = ""
        self.last_error = ""
        self.current_entry_id: str | None = None
        self.current_sink_id: str | None = None
        self.current_path_id: str | None = None
        self.current_rule_rows: list[tuple[str, str, str, str, str]] = []
        self.entry_filters = {"kind": "all", "framework": "all", "confidence": "all"}
        self.sink_filters = {"category": "all", "severity": "all"}
        self.rules_query = ""
        self.source_header = "源码视图：选中项目文件、函数、入口或路径后显示。"
        self.source_text = ""
        self.source_file = ""
        self.source_line = 1
        self.path_details_text = "选择一条路径后显示详情。"
        self.control_flow_text = "选择路径后显示控制流摘要。"
        self.quick_stats_text = "打开项目后显示聚合统计。"
        self.callgraph_rows: list[tuple[int, CallTreeNode, str]] = []
        self.callgraph_caption = CALLGRAPH_CAPTION
        self.path_tree_rows: list[tuple[int, CallTreeNode, str]] = []
        self.path_tree_caption = PATH_TREE_CAPTION
        self.rule_detail_text = "打开项目后加载规则速查。"
        self.set_idle_mode_badge()

    # ----------------------------------------------------------- mode / badge
    def _idle_mode_spec(self) -> tuple[str, str]:
        requested = self.mode_override or self.config.parse_mode
        available, _reason = TreeSitterParser.available()
        if requested == "fallback":
            return "解析模式：降级模式，准确度较低", "mode-fallback"
        if requested in ("treesitter", "auto"):
            if available:
                return "解析模式：tree-sitter", "mode-ts"
            return "解析模式：降级模式，准确度较低", "mode-fallback"
        return "解析模式：降级模式，准确度较低", "mode-fallback"

    def set_idle_mode_badge(self) -> None:
        text, _kind = self._idle_mode_spec()
        self.mode_badge_text = text
        self.mode_badge_kind = _kind
        self.status_mode_label = text.replace("解析模式：", "")

    def _set_mode_badge(self, text: str, kind: str = "mode") -> None:
        self.mode_badge_text = text
        self.mode_badge_kind = kind
        self.status_mode_label = text.replace("解析模式：", "")

    # ----------------------------------------------------------------- scanning
    def scan(self, path_value: str, mode_override: str | None = None, *, progress=None) -> bool:
        path = Path(str(path_value).strip().strip('"').strip("'")).expanduser()
        try:
            if not path.exists():
                raise FileNotFoundError(f"路径不存在: {path}")
            if not path.is_dir():
                raise NotADirectoryError(f"不是目录: {path}")
            root = path.resolve()
        except OSError as exc:
            return self._scan_failed(str(exc))
        self.current_root = str(root)
        self.scan_in_progress = True
        self.mode_override = mode_override
        self.progress_text = "扫描中…"
        self.status_node = "扫描中"
        self.status_confidence = "—"
        self._set_mode_badge("解析模式：检测中…", "mode-pending")
        self.project = None
        self.registry = None
        self._clear_project_views()
        try:
            builder = ProjectBuilder(str(root), self.config, mode=mode_override, progress=progress)
            graph = builder.build()
            registry = builder.registry
        except Exception as exc:
            return self._scan_failed(str(exc))
        self._scan_finished(graph, registry)
        return True

    def _scan_failed(self, message: str) -> bool:
        self.scan_in_progress = False
        self.progress_text = "失败"
        self.last_error = message[:200]
        self.project = None
        self.registry = None
        self.status_node = "扫描失败"
        self.status_confidence = "—"
        self.set_idle_mode_badge()
        return False

    def _scan_finished(self, graph: ProjectGraph, registry: Any) -> None:
        self.scan_in_progress = False
        self.progress_text = "完成"
        self.copy_feedback = ""
        self.project = graph
        self.registry = registry
        self.current_root = graph.root
        self.last_error = ""
        self.status_confidence = "—"
        self.current_entry_id = None
        self.current_sink_id = None
        self.current_path_id = None
        if graph.mode == "fallback":
            self._set_mode_badge("解析模式：降级模式，准确度较低", "mode-fallback")
        elif graph.stats.get("fallback_files"):
            self._set_mode_badge("解析模式：tree-sitter（部分文件降级）", "mode-partial")
        else:
            self._set_mode_badge("解析模式：tree-sitter", "mode-ts")
        self.quick_stats_text = self._render_quick_stats(graph)
        self._refresh_rules()
        entry = self.default_entry()
        path = self.default_path()
        if path is not None:
            self.select_path(path, update_source=False)
        if entry is not None:
            self.select_entry(entry, update_source=True)
        else:
            self.callgraph_rows = flatten_tree(default_call_tree())
            self.callgraph_caption = CALLGRAPH_CAPTION

    def _clear_project_views(self) -> None:
        self.callgraph_rows = flatten_tree(default_call_tree())
        self.callgraph_caption = CALLGRAPH_CAPTION
        self.path_tree_rows = flatten_tree(
            CallTreeNode(
                title="尚未选择路径",
                detail="从“路径”列表中选择一条 AuditPath 查看入口→source→调用链→sink",
                kind="unresolved",
            )
        )
        self.path_tree_caption = PATH_TREE_CAPTION
        self.control_flow_text = "选择路径后显示控制流摘要。"
        self.path_details_text = "选择一条路径后显示详情。"
        self.quick_stats_text = "打开项目后显示聚合统计。"
        self.rule_detail_text = "打开项目后加载规则速查。"
        self.source_text = ""
        self.source_header = "源码视图：选中项目文件、函数、入口或路径后显示。"
        self.status_node = "未选择"
        self.status_confidence = "—"

    # ----------------------------------------------------------------- summary
    def project_name_text(self) -> str:
        if self.project is None:
            return "尚未打开项目"
        return f"项目 {self.project.root}"

    def stats_text(self) -> str:
        graph = self.project
        if graph is None:
            if self.last_error:
                return "扫描失败：" + self.last_error[:200]
            return "正在扫描/解析… 目标代码不会被执行" if self.scan_in_progress else "使用 /open <目录> 打开项目"
        stats = graph.stats
        cache_rate = stats.get("cache_hit_rate", 0.0) * 100
        ignored = f"（忽略 {stats['files_ignored']}）" if stats.get("files_ignored") else ""
        return (
            f"文件 {stats.get('files_analyzed', 0)}{ignored}  ·  函数 {stats.get('functions', 0)}  ·  "
            f"入口 {stats.get('entries', 0)}  ·  路径 {stats.get('paths', 0)}  ·  "
            f"耗时 {stats.get('duration', 0.0):.2f}s  ·  缓存 {cache_rate:.0f}%"
        )

    # --------------------------------------------------------------- filters
    def entry_filter_options(self) -> dict[str, list[str]]:
        entries = self.project.entries if self.project else []
        return {
            "kind": ["all"] + sorted({e.kind for e in entries}),
            "framework": ["all"] + sorted({e.framework for e in entries}),
            "confidence": ["all", "high", "medium", "low"],
        }

    def sink_filter_options(self) -> dict[str, list[str]]:
        sinks = self.project.sinks if self.project else []
        return {
            "category": ["all"] + sorted({s.category for s in sinks}),
            "severity": ["all", "critical", "high", "medium", "low", "info"],
        }

    def filtered_entries(self) -> list[EntryPoint]:
        if self.project is None:
            return []
        k = self.entry_filters
        entries = [
            entry
            for entry in self.project.entries
            if (k["kind"] == "all" or entry.kind == k["kind"])
            and (k["framework"] == "all" or entry.framework == k["framework"])
            and (k["confidence"] == "all" or entry.confidence == k["confidence"])
        ]
        entries.sort(
            key=lambda entry: (-confidence_rank(entry.confidence), entry.kind, entry.file, entry.line)
        )
        return entries

    def entry_labels(self) -> list[tuple[str, str]]:
        rows = []
        for entry in self.filtered_entries():
            label = " · ".join([
                entry.kind, entry.framework, truncate_middle(entry.route, 34),
                truncate_middle(entry.handler_name, 26),
                compact_location(entry.file, entry.line, 30), entry.confidence,
            ])
            rows.append((entry.id, label))
        return rows

    def filtered_sinks(self) -> list[Sink]:
        if self.project is None:
            return []
        f = self.sink_filters
        sinks = [
            sink
            for sink in self.project.sinks
            if (f["category"] == "all" or sink.category == f["category"])
            and (f["severity"] == "all" or sink.severity == f["severity"])
        ]
        sinks.sort(key=lambda s: (-severity_rank(s.severity), s.category, s.file, s.line))
        return sinks

    def sink_labels(self) -> list[tuple[str, str]]:
        rows = []
        for sink in self.filtered_sinks():
            function = self.project.functions.get(sink.function) if self.project else None
            function_label = function.qualified_name if function else sink.function.split("::")[-1]
            label = " · ".join([
                sink.category, sink.severity,
                truncate_middle(sink.call_expr or sink.name, 40),
                truncate_middle(function_label, 30),
                compact_location(sink.file, sink.line, 40),
            ])
            rows.append((sink.id, label))
        return rows

    def sorted_paths(self) -> list[AuditPath]:
        if self.project is None:
            return []
        entries = {entry.id: entry for entry in self.project.entries}
        return sorted(
            self.project.paths,
            key=lambda path: (
                -confidence_rank(path.confidence),
                entries[path.entry].file if path.entry in entries else "",
                entries[path.entry].line if path.entry in entries else 0,
                path.id,
            ),
        )

    def path_labels(self) -> list[tuple[str, str]]:
        if self.project is None:
            return []
        entries = {item.id: item for item in self.project.entries}
        sources = {item.id: item for item in self.project.sources}
        sinks = {item.id: item for item in self.project.sinks}
        rows = []
        for path in self.sorted_paths():
            entry = entries.get(path.entry)
            source = sources.get(path.source)
            sink = sinks.get(path.sink)
            entry_label = entry.route if entry else path.entry
            source_label = source.expression if source else path.source
            sink_label = f"{sink.category}:{sink.name}" if sink else path.sink
            sanitizers = ", ".join(path.sanitizers_seen) if path.sanitizers_seen else "-"
            label = " · ".join([
                path.confidence, truncate_middle(entry_label, 34),
                truncate_middle(source_label, 34), truncate_middle(sink_label, 34),
                str(len(path.hops)), truncate_middle(sanitizers, 24),
            ])
            rows.append((path.id, label))
        return rows

    def entry_tree_rows(self) -> list[tuple[str, str, str]]:
        """(kind, entry_id, label) grouped by entry kind."""
        if self.project is None:
            return []
        grouped: dict[str, list[EntryPoint]] = defaultdict(list)
        for entry in self.project.entries:
            grouped[entry.kind].append(entry)
        rows: list[tuple[str, str, str]] = []
        for kind in sorted(grouped):
            rows.append(("group", "", f"▾ {kind} ({len(grouped[kind])})"))
            for entry in sorted(grouped[kind], key=lambda e: (e.file, e.line, e.route)):
                rows.append((
                    "entry", entry.id,
                    f"  {entry.route} · {entry.handler_name} · {entry.file}:{entry.line} [{entry.confidence}]",
                ))
        return rows

    def project_tree_rows(self) -> list[tuple[str, str, str, int, str]]:
        """(kind, file, function_id, line, label): 'file' or 'function'."""
        if self.project is None:
            return []
        graph = self.project
        entry_functions = {entry.function for entry in graph.entries}
        entries_by_file: dict[str, int] = {}
        for entry in graph.entries:
            fn = graph.functions.get(entry.function)
            if fn is not None:
                entries_by_file[fn.file] = entries_by_file.get(fn.file, 0) + 1
        sinks_by_file: dict[str, int] = Counter(sink.file for sink in graph.sinks)
        sources_by_file: dict[str, int] = Counter(source.file for source in graph.sources)
        rows: list[tuple[str, str, str, int, str]] = []
        files = sorted(
            (item for item in graph.files.values() if not item.is_ignored),
            key=lambda item: item.path,
        )
        for source in files:
            markers = ""
            if entries_by_file.get(source.path):
                markers += f" ●{entries_by_file[source.path]}"
            if sinks_by_file.get(source.path):
                markers += f" ⚠{sinks_by_file[source.path]}"
            if sources_by_file.get(source.path):
                markers += f" ◆{sources_by_file[source.path]}"
            if source.parse_errors:
                markers += f" !{len(source.parse_errors)}"
            rows.append(("file", source.path, "", 1, f"{source.path}{markers}"))
            for function in graph.functions_in_file(source.path)[:500]:
                fmarkers = ""
                if function.id in entry_functions:
                    fmarkers += " ●"
                sink_count = sum(1 for sink in graph.sinks if sink.function == function.id)
                source_count = sum(1 for src in graph.sources if src.function == function.id)
                if sink_count:
                    fmarkers += f" ⚠{sink_count}"
                if source_count:
                    fmarkers += f" ◆{source_count}"
                mark = "● " if function.id in entry_functions else "  "
                rows.append((
                    "function", source.path, function.id, function.line_start,
                    f"    {mark}{function.name}  L{function.line_start}{fmarkers}",
                ))
        return rows

    def unresolved_rows(self) -> list[tuple[str, str]]:
        if self.project is None:
            return []
        graph = self.project
        calls = sorted(
            graph.unresolved_calls,
            key=lambda call: (0 if call.is_dynamic else 1, call.file, call.line, call.callee_name),
        )
        rows = []
        for call in calls:
            caller = graph.functions.get(call.caller)
            caller_label = caller.qualified_name if caller else call.caller.split("::")[-1]
            reason = call.resolution_note or (
                "动态调用，无法静态解析" if call.is_dynamic else "需人工确认"
            )
            if call.is_dynamic:
                reason = "动态调用/反射/计算成员：" + reason
            label = " · ".join([
                truncate_middle(call.callee_name, 30), truncate_middle(caller_label, 28),
                compact_location(call.file, call.line, 36), truncate_middle(reason, 80),
            ])
            rows.append((call.id, label))
        return rows

    # ------------------------------------------------------------- selection
    def default_entry(self) -> EntryPoint | None:
        graph = self.project
        if graph is None or not graph.entries:
            return None
        priority = {
            "http_route": 0, "main": 1, "middleware": 2, "cli": 3, "scheduled": 4,
            "event_listener": 5, "serverless": 6, "exported_handler": 7, "direct_php": 8,
        }
        return sorted(
            graph.entries,
            key=lambda entry: (
                0 if entry.confidence == "high" else 1 if entry.confidence == "medium" else 2,
                priority.get(entry.kind, 9),
                0 if entry.kind != "direct_php" else 1,
                entry.file, entry.line,
            ),
        )[0]

    def default_path(self) -> AuditPath | None:
        graph = self.project
        if graph is None or not graph.paths:
            return None
        entries = {entry.id: entry for entry in graph.entries}
        return sorted(
            graph.paths,
            key=lambda path: (
                -confidence_rank(path.confidence),
                entries[path.entry].file if path.entry in entries else "",
                entries[path.entry].line if path.entry in entries else 0,
                path.id,
            ),
        )[0]

    def select_entry(self, entry: EntryPoint, *, update_source: bool = True) -> None:
        if self.project is None:
            return
        self.current_entry_id = entry.id
        self.current_sink_id = None
        root = build_entry_call_tree(self.project, entry.id)
        self.callgraph_rows = flatten_tree(root)
        self.callgraph_caption = f"{CALLGRAPH_CAPTION}  ·  入口调用链  ·  {truncate_middle(root.title, 50)}"
        function = self.project.functions.get(entry.function)
        if update_source:
            file = function.file if function else entry.file
            line = function.line_start if function else entry.line
            self.load_source(file, line, context=f"入口 {entry.route}")
        self.status_node = f"入口 {entry.route} · {entry.handler_name}"

    def select_sink(self, sink: Sink, *, update_source: bool = True) -> None:
        if self.project is None:
            return
        self.current_sink_id = sink.id
        self.current_entry_id = None
        root = build_reverse_tree(self.project, sink.id)
        self.callgraph_rows = flatten_tree(root)
        self.callgraph_caption = f"{CALLGRAPH_CAPTION}  ·  反向调用链  ·  {truncate_middle(root.title, 50)}"
        if update_source:
            self.load_source(sink.file, sink.line, context=f"Sink {sink.category}:{sink.name}")
        self.status_node = f"Sink {sink.category}:{sink.name}"
        if self.current_path_id is None:
            self.status_confidence = "—"

    def select_path(self, path: AuditPath, *, update_source: bool = True) -> None:
        if self.project is None:
            return
        self.current_path_id = path.id
        root = build_path_tree(self.project, path.id)
        self.path_tree_rows = flatten_tree(root)
        self.path_tree_caption = f"{PATH_TREE_CAPTION}  ·  {path.id}  ·  {path.confidence}"
        self.control_flow_text = render_control_flow_ascii(self.project, path.id)
        self.path_details_text = self._render_path_details(self.project, path)
        self.status_confidence = path.confidence
        self.status_node = f"路径 {path.id}"
        if update_source:
            sink = next((item for item in self.project.sinks if item.id == path.sink), None)
            if sink is not None:
                self.load_source(sink.file, sink.line, context=f"路径 {path.id} · {sink.category}", path=path)

    def _render_path_details(self, graph: ProjectGraph, path: AuditPath) -> str:
        entries = {item.id: item for item in graph.entries}
        sources = {item.id: item for item in graph.sources}
        sinks = {item.id: item for item in graph.sinks}
        entry = entries.get(path.entry)
        source = sources.get(path.source)
        sink = sinks.get(path.sink)
        lines: list[str] = []
        lines.append(f"PATH {path.id}   confidence {path.confidence}")
        lines.append("")
        lines.append("入口  " + (
            f"{entry.kind}/{entry.framework}  {entry.route}\n      {entry.handler_name} · {entry.file}:{entry.line}"
            if entry is not None else "未解析"
        ))
        lines.append("Source  " + (
            f"{source.expression}\n      {source.kind} · {source.file}:{source.line}"
            if source is not None else "未解析"
        ))
        lines.append("Sink  " + (
            f"{sink.name}  [{sink.category}/{sink.severity}]\n      {sink.call_expr}\n      {sink.file}:{sink.line}"
            if sink is not None else "未解析"
        ))
        lines.append("")
        lines.append(f"Hops  ({len(path.hops)} 个函数)")
        for index, function_id in enumerate(path.hops, start=1):
            function = graph.functions.get(function_id)
            if function is None:
                lines.append(f"  {index}. {function_id}")
            else:
                lines.append(f"  {index}. {function.qualified_name}  {function.file}:{function.line_start}")
        lines.append("")
        lines.append("Control flow")
        if path.control_flow:
            for condition in path.control_flow:
                lines.append(f"  • {condition}")
            lines.append("  分支可达性未分析（仅显示路径经过的判断点）")
        else:
            lines.append("  未检测到路径相关分支")
        lines.append("")
        lines.append("Sanitizers seen")
        if path.sanitizers_seen:
            for name in path.sanitizers_seen:
                lines.append(f"  ✓ {name}")
            lines.append("  按名称/表达式匹配，未验证实际参数位置；路径保留供人工复核")
        else:
            lines.append("  未检测到")
        lines.append("")
        lines.append("False-positive risks")
        for risk in path.false_positive_risks:
            lines.append(f"  • {risk}")
        lines.append("")
        lines.append("Explanation")
        lines.append(path.explanation)
        if path.snippet:
            lines.append("")
            lines.append("Snippet")
            lines.append(path.snippet)
        return "\n".join(lines)

    # ---------------------------------------------------------------- source
    def _build_markers(self, file: str, target_line: int = 0, path: AuditPath | None = None) -> dict[int, str]:
        graph = self.project
        markers: dict[int, str] = {}

        def put(line: int, kind: str) -> None:
            if line <= 0:
                return
            existing = markers.get(line)
            if existing is None or _MARKER_PRIORITY.get(kind, 0) > _MARKER_PRIORITY.get(existing, 0):
                markers[line] = kind

        for source in graph.sources:
            if source.file == file:
                put(source.line, "source")
        for sink in graph.sinks:
            if sink.file == file:
                put(sink.line, "sink")
        for entry in graph.entries:
            if entry.file == file:
                put(entry.line, "entry")
        for call in graph.calls:
            if call.file != file:
                continue
            for rule in graph.sanitizers:
                if any(
                    re.search(pattern, call.expression) or re.search(pattern, call.callee_simple or "")
                    for pattern in rule.patterns
                ):
                    put(call.line, "sanitizer")
                    break
        if path is not None:
            for site in path.control_flow_sites:
                if site.get("file") == file:
                    try:
                        put(int(site.get("line", 0)), "branch")
                    except (TypeError, ValueError):
                        continue
        if target_line:
            put(target_line, "target")
        return markers

    def load_source(
        self,
        file: str,
        line: int = 1,
        *,
        context: str = "",
        path: AuditPath | None = None,
    ) -> bool:
        graph = self.project
        if graph is None:
            self.source_header = "源码视图：尚未打开项目"
            self.source_text = ""
            return False
        source = graph.files.get(file)
        if source is None or source.is_ignored:
            self.source_header = f"无法显示源码：{file}（未分析或被忽略）"
            self.source_text = ""
            return False
        root = Path(graph.root).resolve()
        try:
            target = (root / file).resolve()
            target.relative_to(root)
        except (OSError, ValueError):
            self.source_header = "拒绝读取项目目录外的路径"
            self.source_text = ""
            return False
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self.source_header = f"读取失败：{exc}"
            self.source_text = ""
            return False
        markers = self._build_markers(file, line, path)
        lines = text.splitlines()
        saved_line = max(1, line)
        if lines:
            saved_line = min(saved_line, len(lines))
        counts = {kind: 0 for kind in ("sink", "source", "sanitizer", "branch", "entry")}
        for kind in markers.values():
            if kind in counts:
                counts[kind] += 1
        header = f"源码 {compact_location(file, saved_line, 60)}"
        if context:
            header += "  ·  " + truncate_middle(context, 60)
        header += (
            f"\n⚠ sink {counts['sink']}  ◆ source {counts['source']}  ✓ 净化 {counts['sanitizer']}  "
            f"⑂ 分支 {counts['branch']}  ● 入口 {counts['entry']}   只读 · 不执行目标代码"
        )
        prefix = {"sink": "⚠", "source": "◆", "sanitizer": "✓", "branch": "⑂", "entry": "●", "target": "▶"}
        marked_lines = []
        for index, content in enumerate(lines, start=1):
            mark = prefix.get(markers.get(index, ""), " ")
            marked_lines.append(f"{mark} {index:>4}  {content}")
        self.source_header = header
        self.source_text = "\n".join(marked_lines)
        self.source_file = file
        self.source_line = saved_line
        return True

    # ----------------------------------------------------------- callgraph
    def open_call_node(self, node: CallTreeNode, *, from_path: bool = False) -> None:
        if self.project is None:
            return
        if node.file:
            path = self.project.path_by_id(self.current_path_id or "") if from_path else None
            self.load_source(node.file, node.line or 1, context=node.title, path=path)
        if node.title:
            self.status_node = node.title

    # ---------------------------------------------------------------- rules
    def _refresh_rules(self) -> None:
        self.rules_rows()

    def rules_rows(self, query: str | None = None) -> list[tuple[str, str, str, str, str]]:
        if self.registry is None:
            self.current_rule_rows = []
            self.rule_detail_text = "打开项目后加载内置规则与扩展规则。"
            return []
        if query is None:
            query = self.rules_query
        self.rules_query = query
        needle = (query or "").strip().lower()
        rows = []
        for kind, rule_id, languages, origin, detail in self.registry.rule_rows():
            haystack = " ".join((kind, rule_id, languages, origin, detail)).lower()
            if needle and needle not in haystack:
                continue
            rows.append((kind, rule_id, languages, origin, detail))
        self.current_rule_rows = rows
        self.rule_detail_text = f"匹配 {len(rows)} 条规则。选中一行查看规则详情。"
        return rows

    def rules_labels(self, query: str | None = None) -> list[tuple[str, str]]:
        rows = self.rules_rows(query)
        labels = []
        for index, (kind, rule_id, languages, origin, detail) in enumerate(rows):
            detail_label = detail if origin == "builtin" else f"[{origin}] {detail}"
            labels.append((str(index), f"{kind} · {rule_id} · {truncate_middle(detail_label, 110)}"))
        return labels

    def rule_detail(self, index: str | int | None) -> str:
        try:
            idx = int(index)
        except (TypeError, ValueError):
            idx = -1
        row = self.current_rule_rows[idx] if 0 <= idx < len(self.current_rule_rows) else None
        if row is None:
            self.rule_detail_text = "选中一行查看规则详情（内置规则/项目规则/用户规则均会显示来源）。"
            return self.rule_detail_text
        kind, rule_id, languages, origin, detail = row
        text = f"{kind} · {rule_id}\n语言: {languages}    来源: {origin}\n{detail}"
        if origin != "builtin":
            text += "\n扩展规则来自可写的规则层；内置规则可被同名 id 覆盖。"
        self.rule_detail_text = text
        return text

    # --------------------------------------------------------------- stats
    def _render_quick_stats(self, graph: ProjectGraph) -> str:
        stats = graph.stats
        lines: list[str] = []
        lines.append("扫描与解析")
        lines.append(f"  模式      {stats.get('mode_label') or graph.mode_label}")
        lines.append(
            f"  文件      {stats.get('files_analyzed', 0)} 分析 / "
            f"{stats.get('files_ignored', 0)} 忽略 · 布局 {stats.get('files_total', 0)}"
        )
        lines.append(f"  耗时      {stats.get('duration', 0):.2f}s")
        lines.append(
            f"  缓存      命中率 {stats.get('cache_hit_rate', 0) * 100:.0f}% "
            f"({stats.get('cache_hits', 0)}/{stats.get('cache_hits', 0) + stats.get('cache_misses', 0)})"
        )
        lines.append(
            f"  解析错误  {stats.get('parse_errors', 0)} · 降级文件 {stats.get('fallback_files', 0)}"
        )
        lines.append("")
        lines.append("Sink 按类别")
        categories = Counter(sink.category for sink in graph.sinks)
        by_category: dict[str, list] = defaultdict(list)
        for sink in graph.sinks:
            by_category[sink.category].append(sink)
        if not categories:
            lines.append("  未识别到 sink")
        for category, count in sorted(categories.items(), key=lambda pair: (-pair[1], pair[0])):
            severities = Counter(sink.severity for sink in by_category[category])
            parts = [
                f"{severity} {severities[severity]}"
                for severity in ("critical", "high", "medium", "low", "info")
                if severities.get(severity)
            ]
            lines.append(f"  {category:<20} {count:>4} 处  " + " · ".join(parts))
        sink_by_id = {sink.id: sink for sink in graph.sinks}
        path_categories = Counter(
            sink_by_id[path.sink].category for path in graph.paths if path.sink in sink_by_id
        )
        lines.append("")
        lines.append("路径置信度")
        if graph.paths:
            for level in ("high", "medium", "low"):
                count = sum(1 for path in graph.paths if path.confidence == level)
                lines.append(f"  {level:<8} {count}")
            if path_categories:
                lines.append(
                    "  按 sink 类别: "
                    + ", ".join(f"{category}={count}" for category, count in path_categories.most_common())
                )
        else:
            lines.append("  未生成路径")
        lines.append("")
        lines.append("入口按类型")
        entry_counts = Counter(entry.kind for entry in graph.entries)
        if entry_counts:
            for kind, count in entry_counts.most_common():
                lines.append(f"  {kind:<20} {count}")
        else:
            lines.append("  未识别到入口")
        lines.append("")
        lines.append("调用图")
        dynamic_count = sum(1 for call in graph.unresolved_calls if call.is_dynamic)
        lines.append(
            f"  函数 {stats.get('functions', 0)} · 调用 {stats.get('calls', 0)} · "
            f"已解析 {stats.get('resolved_calls', 0)}"
        )
        lines.append(
            f"  未解析 {stats.get('unresolved_calls', 0)}（动态/反射 {dynamic_count}）· 环 {stats.get('cycles', 0)}"
        )
        lines.append(
            f"  入口 stub {stats.get('stub_entries', 0)} · 路径截断 {'是' if stats.get('paths_truncated') else '否'}"
        )
        return "\n".join(lines)

    # --------------------------------------------------------------- status
    def status_text(self) -> str:
        pieces = [
            ("解析", self.status_mode_label or "未加载"),
            ("节点", self.status_node or "—"),
            ("路径置信度", self.status_confidence or "—"),
            ("进度", self.progress_text or "就绪"),
            ("复制", self.copy_feedback or "未复制"),
        ]
        return "  │  ".join(f"{label} {value}" for label, value in pieces)

    def set_copy_feedback(self, message: str) -> None:
        self.copy_feedback = message[:100]

    def path_summary(self, path: AuditPath) -> str:
        graph = self.project
        entry = next((item for item in graph.entries if item.id == path.entry), None)
        source = next((item for item in graph.sources if item.id == path.source), None)
        sink = next((item for item in graph.sinks if item.id == path.sink), None)
        lines = [
            f"audit-tui {path.id} confidence={path.confidence}",
            f"entry: {entry.kind if entry else '?'} {entry.route if entry else path.entry} ({entry.file if entry else '?'})",
            f"source: {source.expression if source else path.source} [{source.kind if source else '?'}] at {source.file if source else '?'}:{source.line if source else '?'}",
            f"sink: {sink.category if sink else '?'}:{sink.name if sink else '?'} at {sink.file if sink else '?'}:{sink.line if sink else '?'}",
            f"hops: {' -> '.join(path.hops)}",
            f"sanitizers_seen: {', '.join(path.sanitizers_seen) or '-'}",
            "control_flow: " + (" | ".join(path.control_flow) or "-"),
            "false_positive_risks:",
            *[f"  - {risk}" for risk in path.false_positive_risks],
            f"explanation: {path.explanation}",
        ]
        return "\n".join(lines)

    def path_summary_text(self) -> str:
        if self.project is None or self.current_path_id is None:
            self.set_copy_feedback("未选择路径")
            return ""
        path = self.project.path_by_id(self.current_path_id)
        if path is None:
            self.set_copy_feedback("路径已失效")
            return ""
        return self.path_summary(path)


def default_call_tree() -> CallTreeNode:
    return CallTreeNode(
        title="尚未选择入口",
        detail="在左侧入口列表中选择路由/CLI/事件入口，或将光标放到 Sink 上",
        kind="unresolved",
    )
