"""Sequential transform pipeline with traceable intermediate values."""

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
    input_value: str
    output_value: str
    changed: bool
    error: str | None = None


@dataclass(frozen=True)
class PipelineResult:
    target: str
    output: str
    steps: tuple[PipelineStep, ...]
    error: str | None = None

    @property
    def changed_steps(self) -> int:
        return sum(1 for step in self.steps if step.changed)

    @property
    def chain_ids(self) -> tuple[str, ...]:
        return tuple(step.transform_id for step in self.steps)

    def trace_text(self) -> str:
        if not self.steps:
            return "尚未选择绕过技术；预览保留原始输入。"
        lines: list[str] = []
        for step in self.steps:
            lines.append(f"{step.index + 1}. {step.name}  [{step.transform_id}]")
            if step.error:
                lines.append(f"   ⚠ 出错: {step.error}")
            elif step.changed:
                lines.append(f"   {step.input_value}")
                lines.append(f"   → {step.output_value}")
            else:
                lines.append(f"   （无变化）{step.output_value}")
        return "\n".join(lines)

    def steps_summary(self) -> str:
        if not self.steps:
            return "空技术链"
        return " → ".join(step.name for step in self.steps)


class TransformPipeline:
    """Runs transforms in order and can recompute from any step.

    The pipeline itself performs no I/O.  Callers can reuse unchanged prefix
    steps when removing a middle technique (``start_index``/``prefix_steps``).
    """

    def __init__(self, transforms: Sequence[Transform]) -> None:
        self.transforms: list[Transform] = list(transforms)

    def run(
        self,
        target: str,
        *,
        start_index: int = 0,
        prefix_steps: Sequence[PipelineStep] = (),
        start_value: str | None = None,
    ) -> PipelineResult:
        if not 0 <= start_index <= len(self.transforms):
            raise IndexError("start_index outside transform chain")
        steps: list[PipelineStep] = list(prefix_steps)[:start_index]
        current = target if start_value is None else start_value
        error: str | None = None

        for index in range(start_index, len(self.transforms)):
            transform = self.transforms[index]
            output, step_error = transform.apply_checked(current)
            steps.append(
                PipelineStep(
                    index=index,
                    transform_id=transform.id,
                    name=transform.name,
                    category=transform.category,
                    input_value=current,
                    output_value=output,
                    changed=output != current,
                    error=step_error,
                )
            )
            if step_error:
                error = f"第 {index + 1} 步「{transform.name}」失败：{step_error}"
                break
            current = output

        return PipelineResult(target=target, output=current, steps=tuple(steps), error=error)

    @staticmethod
    def remove_and_recompute(
        pipeline: "TransformPipeline",
        previous: PipelineResult,
        target: str,
        index: int,
    ) -> tuple[list[Transform], PipelineResult]:
        """Remove ``index`` and recompute only that step and everything after."""

        if not 0 <= index < len(pipeline.transforms):
            raise IndexError("step outside transform chain")
        if not 0 <= index < len(previous.steps):
            raise IndexError("step outside pipeline result")
        removed = pipeline.transforms.pop(index)
        del removed  # the caller owns the previous result for audit display
        prefix = previous.steps[:index]
        start_value = previous.steps[index].input_value
        result = pipeline.run(target, start_index=index, prefix_steps=prefix, start_value=start_value)
        return list(pipeline.transforms), result
