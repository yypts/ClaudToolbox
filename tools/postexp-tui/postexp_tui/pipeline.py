"""Pure-string construction pipeline.

The pipeline applies skeleton steps in order to a seed text, records the
intermediate result after every step, and appends the echo layer.  It never
evaluates, executes, renders through a template engine, or sends anything.
"""
from __future__ import annotations

from typing import Iterable, Sequence

from .models import PipelineResult, PresetBase, StepTrace


def append_skeleton(text: str, skeleton: str) -> str:
    """Append a skeleton block with a single separating newline."""
    skeleton = skeleton.strip("\n")
    if not skeleton:
        return text
    if not text.strip():
        return skeleton
    return text.rstrip("\n") + "\n" + skeleton


def remove_block(text: str, skeleton: str, hint_offset: int = 0) -> tuple[str, bool]:
    """Remove one occurrence of ``skeleton`` from ``text``.

    The occurrence nearest to ``hint_offset`` is chosen.  One adjacent newline
    (preferring the preceding one) is removed with the block so that removing
    a middle step does not leave a doubled blank line.  Exact string matching
    is intentional; callers get ``(text, False)`` when the user has edited the
    skeleton and can apply their own fallback.
    """
    if not skeleton or not text:
        return text, False
    positions: list[int] = []
    start = 0
    while True:
        index = text.find(skeleton, start)
        if index < 0:
            break
        positions.append(index)
        start = index + 1
    if not positions:
        return text, False
    position = min(positions, key=lambda p: abs(p - hint_offset))
    end = position + len(skeleton)
    if position > 0 and text[position - 1] == "\n":
        position -= 1
        # If the block was the only middle block, avoid leaving two blank lines.
        if position > 0 and end < len(text) and text[position - 1] == "\n" and text[end] == "\n":
            pass
    elif end < len(text) and text[end] == "\n":
        end += 1
    return text[:position] + text[end:], True


def compose_preview(working_text: str, echo_text: str = "", aux_text: str = "", aux_label: str = "") -> str:
    """Build the read-only preview text from its three independent layers."""
    parts: list[str] = []
    if working_text.strip():
        parts.append(working_text.rstrip("\n"))
    if echo_text.strip():
        parts.append(echo_text.strip("\n"))
    if aux_text.strip():
        header = f"[辅助输出 · {aux_label}]" if aux_label else "[辅助输出]"
        parts.append(header + "\n" + aux_text.strip("\n"))
    return "\n\n".join(parts)


class Pipeline:
    """Compose skeleton steps and keep a trace of intermediate previews."""

    def trace(
        self,
        base_text: str,
        steps: Sequence[PresetBase | str],
        echo_text: str = "",
    ) -> PipelineResult:
        current = base_text.rstrip("\n") if base_text.strip() else ""
        traces: list[StepTrace] = []
        for step in steps:
            if isinstance(step, str):
                step_id = ""
                name = ""
                skeleton = step
            else:
                step_id = step.id
                name = step.name
                skeleton = step.skeleton
            if not skeleton.strip():
                # Knowledge-only steps do not change the text but remain in
                # the trace for traceability.
                traces.append(
                    StepTrace(step_id, name, skeleton, compose_preview(current, echo_text))
                )
                continue
            current = append_skeleton(current, skeleton)
            traces.append(
                StepTrace(step_id, name, skeleton, compose_preview(current, echo_text))
            )
        preview = compose_preview(current, echo_text)
        return PipelineResult(
            base_text=base_text,
            output=current,
            echo_block=echo_text,
            preview=preview,
            traces=tuple(traces),
        )

    def recompute_from(
        self,
        base_text: str,
        steps: Sequence[PresetBase | str],
        start_index: int = 0,
        echo_text: str = "",
    ) -> PipelineResult:
        """Recalculate from ``start_index`` onward.

        Steps before ``start_index`` are treated as already part of
        ``base_text``; only the suffix is appended again.  This is the pure
        engine equivalent of "remove step N and recompute later steps".
        """
        suffix = list(steps[start_index:])
        return self.trace(base_text, suffix, echo_text)

    def remove_step(
        self,
        base_text: str,
        steps: Sequence[PresetBase | str],
        index: int,
        echo_text: str = "",
    ) -> tuple[PipelineResult, list[PresetBase | str]]:
        """Return a fresh trace and step list after removing one step."""
        remaining = [step for i, step in enumerate(steps) if i != index]
        return self.trace(base_text, remaining, echo_text), remaining
