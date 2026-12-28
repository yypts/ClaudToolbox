"""Internal candidate structures shared by fingerprint modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class StepCandidate:
    function: str
    function_start: int
    address: int
    kind: str
    operation: str
    operand_summary: str
    operand_address: int | None
    loop_info: dict | None
    confidence: str
    notes: str = ""
    algorithm: str | None = None
    variant: str | None = None
    invertible: str = "unknown"
    tables: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class FunctionCandidate:
    """A recognised transform (or group of simple transforms) in one function."""

    function: str
    start: int
    end: int
    steps: list[StepCandidate]
    algorithm: str | None = None
    variant: str | None = None
    confidence: str = "medium"
    invertible: str = "unknown"
    evidence: list[str] = field(default_factory=list)
    notes: str = ""
    tables: list[str] = field(default_factory=list)
    priority: int = 100
    consumed_loops: set[int] = field(default_factory=set)
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = "transform"  # transform / algorithm

    @property
    def first_address(self) -> int:
        return min((s.address for s in self.steps), default=self.start)


@dataclass
class Classification:
    candidates: list[FunctionCandidate]
    algorithms: list[Any]  # AlgorithmMatch objects (avoid import cycle)
    logs: list[str]
    consumed_loops: set[tuple[int, int]]  # (function_start, loop header)


def confidence_rank(value: str) -> int:
    return {"high": 3, "medium": 2, "low": 1, "unknown": 0}.get(value, 0)


def min_confidence(*values: str) -> str:
    if not values:
        return "unknown"
    return min(values, key=confidence_rank)


def combine_invertible(values: list[str]) -> str:
    if any(v == "no" for v in values):
        return "no"
    if any(v in {"unknown", ""} for v in values) or not values:
        return "unknown"
    if any(v == "partial" for v in values):
        return "partial"
    return "yes"
