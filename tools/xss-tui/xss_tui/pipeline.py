"""Ordered transform pipeline with per-step traceability."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .transforms.base import Transform


@dataclass(frozen=True)
class PipelineStep:
    index: int
    transform_id: str
    name: str
    category: str
    before: str
    after: str
    error: str = ""

    @property
    def changed(self) -> bool:
        return self.before != self.after and not self.error

    def trace_line(self) -> str:
        error = f" [{self.error}]" if self.error else ""
        return f"{self.index + 1}. {self.name}{error}: {self.before!r} → {self.after!r}"


@dataclass(frozen=True)
class PipelineResult:
    original: str
    final: str
    steps: tuple[PipelineStep, ...] = ()
    errors: tuple[str, ...] = ()

    def chain_names(self) -> list[str]:
        return [step.name for step in self.steps]

    def trace_lines(self) -> list[str]:
        return [step.trace_line() for step in self.steps]


def run_pipeline(payload: str, transforms: Sequence[Transform]) -> PipelineResult:
    """Apply transforms in the exact order supplied, keeping each intermediate."""

    current = payload
    steps: list[PipelineStep] = []
    errors: list[str] = []
    for index, transform in enumerate(transforms):
        before = current
        error = ""
        try:
            after = transform.apply(current)
            if not isinstance(after, str):
                raise TypeError("apply() 未返回字符串")
        except Exception as exc:  # one failing plugin must not break the preview
            after = before
            error = f"{type(exc).__name__}: {exc}"
            errors.append(f"{transform.name}: {error}")
        steps.append(
            PipelineStep(
                index=index,
                transform_id=transform.id,
                name=transform.name,
                category=transform.category,
                before=before,
                after=after,
                error=error,
            )
        )
        current = after
    return PipelineResult(
        original=payload,
        final=current,
        steps=tuple(steps),
        errors=tuple(errors),
    )


def rerun_without(
    payload: str,
    transforms: Sequence[Transform],
    remove_index: int,
) -> PipelineResult:
    """Remove one step and recompute all later steps from the remaining chain."""

    remaining = [
        transform for index, transform in enumerate(transforms) if index != remove_index
    ]
    return run_pipeline(payload, remaining)


__all__ = ["PipelineStep", "PipelineResult", "run_pipeline", "rerun_without"]
