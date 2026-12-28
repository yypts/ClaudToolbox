"""Taint-source (user-input) catalogue detection by regex and line ownership."""
from __future__ import annotations

import re

from ..core.model import TaintSource
from ..core.registry import RuleRegistry, SourceRule
from ..parser.base import FileAnalysis

COMMENT_PREFIXES = ("//", "/*", "*", "#", "--")


class SourceDetector:
    def __init__(
        self,
        registry: RuleRegistry,
        analyses: dict[str, FileAnalysis],
        texts: dict[str, str],
    ) -> None:
        self.registry = registry
        self.analyses = analyses
        self.texts = texts

    def detect(self) -> list[TaintSource]:
        sources: list[TaintSource] = []
        for file, analysis in self.analyses.items():
            text = self.texts.get(file, "")
            language = analysis.file.language
            rules = self.registry.sources_for(language)
            if not rules:
                continue
            owners = analysis.line_owner_map(analysis.file.lines)
            for line_no, line in enumerate(text.splitlines(), start=1):
                function_id = owners.get(line_no)
                if not function_id:
                    continue
                stripped = line.lstrip()
                if not stripped or stripped.startswith(COMMENT_PREFIXES):
                    continue
                # Keep the longest non-overlapping match(es) on one line so
                # nested source patterns (request.args vs request.args.get)
                # do not create duplicate paths.
                candidates: list[tuple[int, int, str, SourceRule]] = []
                for rule in rules:
                    for match in re.finditer(rule.pattern, line):
                        expr = match.groupdict().get("expr") or match.group(0)
                        expr = expr.strip()
                        if not expr:
                            continue
                        candidates.append((match.start(), match.end(), expr, rule))
                if not candidates:
                    continue
                candidates.sort(key=lambda item: (-(item[1] - item[0]), item[0]))
                chosen: list[tuple[int, int, str, SourceRule]] = []
                for candidate in candidates:
                    start, end, expr, rule = candidate
                    if any(
                        not (end <= other_start or start >= other_end)
                        for other_start, other_end, _expr, _rule in chosen
                    ):
                        continue
                    if any(expr == item[2] and rule.kind == item[3].kind for item in chosen):
                        continue
                    chosen.append(candidate)
                seen_expr: set[tuple[str, str]] = set()
                for _start, _end, expr, rule in chosen:
                    key = (expr, rule.kind)
                    if key in seen_expr:
                        continue
                    seen_expr.add(key)
                    sources.append(
                        TaintSource(
                            id="",
                            function=function_id,
                            kind=rule.kind,
                            expression=expr[:300],
                            file=file,
                            line=line_no,
                            language=language,
                        )
                    )
        sources.sort(
            key=lambda item: (
                item.file,
                item.line,
                item.function,
                item.expression,
                item.kind,
            )
        )
        for index, source in enumerate(sources, start=1):
            source.id = f"source-{index:04d}"
        return sources

    def total_rules(self) -> int:
        return len(self.registry.sources)
