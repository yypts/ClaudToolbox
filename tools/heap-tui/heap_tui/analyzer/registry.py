"""Attack-path registry and the public analyze() entry point."""

from __future__ import annotations

from ..core.consistency import ConsistencyIssue, check_consistency
from ..core.model import HeapState
from . import bins, fastbin, hooks, house, overlap, targets, tcache
from .base import AnalysisContext, AttackPath, build_context, sort_paths

ANALYZER_MODULES = (tcache, fastbin, bins, house, overlap, hooks, targets)


def analyze_with_context(state: HeapState, issues: list[ConsistencyIssue] | None = None) -> tuple[list[AttackPath], AnalysisContext]:
    if issues is None:
        issues = check_consistency(state)
    ctx = build_context(state, issues)
    paths: list[AttackPath] = []
    for module in ANALYZER_MODULES:
        paths.extend(module.analyze(ctx))
    paths = sort_paths(paths)
    ctx.paths = paths
    return paths, ctx


def analyze(state: HeapState) -> list[AttackPath]:
    paths, _ = analyze_with_context(state)
    return paths


def find_path(paths: list[AttackPath], path_id: str) -> AttackPath | None:
    return next((path for path in paths if path.id == path_id), None)


def feasibility_counts(paths: list[AttackPath]) -> dict[str, int]:
    counts = {"feasible": 0, "partial": 0, "blocked": 0, "not_applicable": 0}
    for path in paths:
        counts[path.feasibility] = counts.get(path.feasibility, 0) + 1
    return counts
