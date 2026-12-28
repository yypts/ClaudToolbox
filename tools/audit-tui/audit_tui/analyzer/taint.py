"""Minimal taint vocabulary shared by the path builder.

This module deliberately implements no pointer/alias/path-sensitive analysis.
Taint is just a tiny set of source/sanitizer identifiers carried through
syntactic assignments and call arguments, one to a few frames deep.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..parser.base import IDENTIFIER_RE

TAINT_LIMIT = 12


@dataclass(frozen=True)
class Taint:
    sources: frozenset[str] = frozenset()
    sanitizers: frozenset[str] = frozenset()

    @classmethod
    def empty(cls) -> "Taint":
        return cls()

    @classmethod
    def from_source(cls, source_id: str) -> "Taint":
        return cls(sources=frozenset({source_id}))

    def with_source(self, source_id: str) -> "Taint":
        return self.merged(Taint(frozenset({source_id}), frozenset()))

    def with_sanitizers(self, names: list[str]) -> "Taint":
        if not names:
            return self
        return Taint(
            sources=self.sources,
            sanitizers=self.sanitizers | frozenset(names),
        )

    def merged(self, other: "Taint | None") -> "Taint":
        if other is None:
            return self
        sources = self.sources | other.sources
        sanitizers = self.sanitizers | other.sanitizers
        # Keep execution bounded for pathological fan-out.  Sorting makes
        # state signatures deterministic.
        if len(sources) > TAINT_LIMIT:
            sources = frozenset(sorted(sources)[:TAINT_LIMIT])
        if len(sanitizers) > TAINT_LIMIT * 2:
            sanitizers = frozenset(sorted(sanitizers)[: TAINT_LIMIT * 2])
        return Taint(sources=sources, sanitizers=sanitizers)

    @property
    def is_tainted(self) -> bool:
        return bool(self.sources)

    @property
    def sorted_sources(self) -> tuple[str, ...]:
        return tuple(sorted(self.sources))

    @property
    def sorted_sanitizers(self) -> tuple[str, ...]:
        return tuple(sorted(self.sanitizers))

    def signature(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return (self.sorted_sources, self.sorted_sanitizers)


def merge_taints(taints) -> Taint:
    merged = Taint.empty()
    for taint in taints:
        merged = merged.merged(taint)
    return merged


def mentions(expression: str, env: dict[str, Taint]) -> Taint:
    """Union taint from every environment identifier mentioned in expression."""

    result = Taint.empty()
    for identifier in set(IDENTIFIER_RE.findall(expression or "")):
        result = result.merged(env.get(identifier))
    return result


def safe_snippet(text: str, limit: int = 400) -> str:
    cleaned = re.sub(r"[ \t]+", " ", (text or "").strip())
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."
