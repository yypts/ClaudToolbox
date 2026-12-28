"""Build the full ProjectGraph: scan, parse, detect, resolve, taint, paths."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from ..analyzer.callgraph import CallGraphBuilder, CallGraphResult
from ..analyzer.entry_detector import EntryDetector
from ..analyzer.path_builder import PathBuilder
from ..analyzer.sanitizer_detector import SanitizerDetector
from ..analyzer.sink_detector import SinkDetector
from ..analyzer.source_detector import SourceDetector
from ..analyzer.symbols import SymbolIndex
from ..parser.base import FileAnalysis
from ..parser.fallback_parser import FallbackParser
from ..parser.treesitter_parser import TreeSitterParser, TreeSitterUnavailable
from .cache import ParseCache
from .config import Config
from .model import ProjectGraph
from .registry import RuleRegistry
from .scanner import scan_project


class ProjectBuilder:
    """Orchestrate an auditable, read-only project build.

    ``mode`` accepts auto / treesitter / fallback and overrides config.  The
    progress callback receives ``(done_files, total_files)``; it may be called
    from a worker thread and should marshal to the UI itself.
    """

    def __init__(
        self,
        root: str | Path,
        config: Config | None = None,
        mode: str | None = None,
        progress: Callable[[int, int], None] | None = None,
    ) -> None:
        self.root = Path(root).expanduser().resolve()
        self.config = config or Config()
        self.mode_override = mode
        self.progress = progress
        self.registry: RuleRegistry | None = None
        self.cache: ParseCache | None = None
        self.mode = "fallback"
        self.requested_mode = ""
        self.available, self.availability_reason = TreeSitterParser.available()

    def build(self) -> ProjectGraph:
        started = time.perf_counter()
        scan = scan_project(self.root, self.config)
        self.registry = RuleRegistry(self.config, self.root)
        notes: list[str] = []
        notes.extend(self.config.errors)
        notes.extend(scan.errors)
        notes.extend(f"规则: {item}" for item in self.registry.errors)

        requested = (
            self.mode_override
            if self.mode_override in {"auto", "treesitter", "fallback"}
            else self.config.parse_mode
        )
        if requested not in {"auto", "treesitter", "fallback"}:
            notes.append(f"未知解析模式 {requested!r}，已回退到 auto")
            requested = "auto"
        self.requested_mode = requested

        tree_parser: TreeSitterParser | None = None
        if requested in {"auto", "treesitter"} and self.available:
            try:
                tree_parser = TreeSitterParser()
                actual_mode = "treesitter"
            except Exception as exc:
                actual_mode = "fallback"
                notes.append(f"tree-sitter 初始化失败，使用降级解析: {exc}")
                tree_parser = None
        else:
            actual_mode = "fallback"
            if requested in {"auto", "treesitter"} and not self.available:
                notes.append(f"tree-sitter 不可用，使用降级解析: {self.availability_reason}")
            elif requested == "fallback":
                notes.append("已强制降级模式（fallback）")
        if requested == "fallback" and actual_mode != "fallback":
            actual_mode = "fallback"
        self.mode = actual_mode
        fallback_parser = FallbackParser()
        self.cache = ParseCache(self.config.cache_dir, self.root)

        analyses: dict[str, FileAnalysis] = {}
        texts: dict[str, str] = {}
        cache_hits = 0
        cache_misses = 0
        fallback_files = 0
        treesitter_files = 0
        files_ignored = 0
        files_analyzed = 0
        read_errors: list[str] = []
        total_files = len(scan.files)
        parse_started = time.perf_counter()
        for processed, file in enumerate(sorted(scan.files), start=1):
            source = scan.files[file]
            if source.is_ignored:
                files_ignored += 1
                self._progress(processed, total_files)
                continue
            path = self.root / file
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                message = f"读取失败: {exc}"
                source.parse_errors.append(message)
                read_errors.append(f"{file}: {exc}")
                self._progress(processed, total_files)
                continue
            texts[file] = text

            analysis: FileAnalysis | None = None
            cache_hit = False
            if self.cache is not None:
                if actual_mode == "treesitter":
                    analysis = self.cache.load(source, "treesitter") or self.cache.load(
                        source, "fallback"
                    )
                else:
                    analysis = self.cache.load(source, "fallback")
                cache_hit = analysis is not None
            if cache_hit:
                cache_hits += 1
            else:
                cache_misses += 1
                analysis = self._parse_with_mode(
                    source, text, actual_mode, tree_parser, fallback_parser
                )

            if analysis is None:
                self._progress(processed, total_files)
                continue
            analyses[file] = analysis
            files_analyzed += 1
            source.parse_errors = list(analysis.parse_errors)
            if source.parse_mode == "fallback":
                fallback_files += 1
            elif source.parse_mode == "treesitter":
                treesitter_files += 1

            if not cache_hit and self.cache is not None:
                # Store under the primary mode too when a tree-sitter run had
                # to fall back for one grammar; this keeps subsequent scans
                # cache-hit without retrying a broken grammar every time.
                if actual_mode == "treesitter":
                    self.cache.save(analysis, "treesitter")
                    if source.parse_mode == "fallback":
                        self.cache.save(analysis, "fallback")
                else:
                    self.cache.save(analysis, "fallback")
                if self.cache.errors:
                    notes.append("缓存写入错误: " + "; ".join(self.cache.errors[-3:]))
            self._progress(processed, total_files)
        parse_duration = time.perf_counter() - parse_started

        if actual_mode == "fallback":
            mode_label = "降级模式，准确度较低"
        elif fallback_files:
            mode_label = "tree-sitter（部分文件降级）"
        else:
            mode_label = "tree-sitter"

        index = SymbolIndex(analyses, self.root, scan.frameworks)
        callgraph_result: CallGraphResult = CallGraphBuilder(
            index, analyses
        ).build()
        entry_detector = EntryDetector(
            self.registry,
            index,
            analyses,
            texts,
            scan.frameworks,
        )
        entries = entry_detector.detect()
        sources = SourceDetector(self.registry, analyses, texts).detect()
        sinks = SinkDetector(self.registry, analyses, texts).detect()
        sanitizers = SanitizerDetector.definition(self.registry)
        path_builder = PathBuilder(
            index,
            analyses,
            entries,
            sources,
            sinks,
            callgraph_result,
            SanitizerDetector(self.registry),
            texts,
            confidence_threshold=self.config.confidence_threshold,
        )
        paths = path_builder.build()

        functions = dict(sorted(index.functions.items()))
        callgraph = {
            function_id: list(callgraph_result.callgraph.get(function_id, []))
            for function_id in functions
        }
        reverse = {
            function_id: list(callgraph_result.reverse_callgraph.get(function_id, []))
            for function_id in functions
        }
        all_calls = sorted(
            (call for analysis in analyses.values() for call in analysis.calls),
            key=lambda call: (call.file, call.line, call.col, call.callee_name, call.id),
        )
        unresolved = sorted(
            (call for call in all_calls if call.callee_resolved is None),
            key=lambda call: (call.file, call.line, call.callee_name),
        )
        cache_total = cache_hits + cache_misses
        cache_rate = (cache_hits / cache_total) if cache_total else 0.0
        parse_errors = sum(len(source.parse_errors) for source in scan.files.values())
        stub_entries = sum(
            1
            for entry in entries
            if (function := functions.get(entry.function)) is not None
            and function.is_stub
        )
        duration = time.perf_counter() - started
        notes.extend(read_errors)
        if path_builder.truncated:
            notes.append("路径数量达到上限，结果可能被截断")
        if fallback_files and actual_mode == "treesitter":
            notes.append(f"{fallback_files} 个文件在 tree-sitter 模式下由降级解析器处理")
        if parse_errors:
            notes.append(f"解析错误/降级提示 {parse_errors} 条（详见文件）")
        stats = {
            "mode": actual_mode,
            "mode_label": mode_label,
            "requested_mode": requested,
            "files_total": len(scan.files),
            "files_analyzed": files_analyzed,
            "files_ignored": files_ignored,
            "functions": len(functions),
            "entries": len(entries),
            "sources": len(sources),
            "sinks": len(sinks),
            "paths": len(paths),
            "calls": len(all_calls),
            "resolved_calls": len(all_calls) - len(unresolved),
            "unresolved_calls": len(unresolved),
            "parse_errors": parse_errors,
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
            "cache_hit_rate": cache_rate,
            "fallback_files": fallback_files,
            "treesitter_files": treesitter_files,
            "scan_duration": scan.duration,
            "parse_duration": parse_duration,
            "duration": duration,
            "frameworks": list(scan.frameworks),
            "cycles": len(callgraph_result.cycles),
            "stub_entries": stub_entries,
            "paths_truncated": path_builder.truncated,
        }
        return ProjectGraph(
            files=scan.files,
            functions=functions,
            calls=all_calls,
            entries=entries,
            sources=sources,
            sinks=sinks,
            sanitizers=sanitizers,
            paths=paths,
            callgraph=callgraph,
            reverse_callgraph=reverse,
            unresolved_calls=unresolved,
            stats=stats,
            root=str(self.root),
            mode=actual_mode,
            requested_mode=requested,
            project_frameworks=list(scan.frameworks),
            mode_label=mode_label,
            notes=notes,
        )

    def _progress(self, done: int, total: int) -> None:
        if self.progress is None:
            return
        try:
            self.progress(done, total)
        except Exception:
            pass

    def _parse_with_mode(
        self,
        source,
        text: str,
        actual_mode: str,
        tree_parser: TreeSitterParser | None,
        fallback_parser: FallbackParser,
    ) -> FileAnalysis | None:
        if actual_mode == "treesitter" and tree_parser is not None:
            try:
                return tree_parser.analyze(source, text)
            except TreeSitterUnavailable as exc:
                fallback = fallback_parser.analyze(source, text)
                fallback.parse_errors.insert(0, f"tree-sitter 语法库不可用，本文件降级: {exc}")
                source.parse_errors = list(fallback.parse_errors)
                return fallback
            except Exception as exc:
                fallback = fallback_parser.analyze(source, text)
                fallback.parse_errors.insert(0, f"tree-sitter 解析失败，本文件降级: {exc}")
                source.parse_errors = list(fallback.parse_errors)
                return fallback
        try:
            return fallback_parser.analyze(source, text)
        except Exception as exc:
            source.parse_errors.append(f"降级解析失败: {exc}")
            source.is_ignored = True
            source.ignore_reason = "降级解析失败"
            return None
