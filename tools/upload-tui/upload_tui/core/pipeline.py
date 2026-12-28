"""Ordered transform pipeline with intermediate results and recomputation."""

from __future__ import annotations

from dataclasses import dataclass, replace

from .model import UploadPayload, UploadTransform, UploadVariant
from .request_builder import build_request_skeleton
from .utils import unique_join


@dataclass
class PipelineStep:
    index: int
    transform_id: str
    transform_name: str
    input_payload: UploadPayload
    output_payload: UploadPayload


@dataclass
class PipelineResult:
    base: UploadPayload
    steps: list[PipelineStep]
    final: UploadPayload
    variant: UploadVariant
    transforms: list[UploadTransform]

    def without_step(self, index: int) -> "PipelineResult":
        """Re-run all remaining transforms from the stored base payload."""
        transforms = [
            step_transform
            for position, step_transform in enumerate(self.transforms)
            if position != index
        ]
        return run_pipeline(self.base, transforms)


_BASE_NOTE = "仅骨架预览：占位符需在授权环境中自行替换；不发送请求、不执行生成内容。"


def _variant_id(transform_ids: list[str]) -> str:
    return "-".join(transform_ids) if transform_ids else "base"


def run_pipeline(base: UploadPayload, transforms: list[UploadTransform]) -> PipelineResult:
    """Apply transforms in order.  Each function must return a new payload."""
    current = base
    steps: list[PipelineStep] = []
    for index, transform in enumerate(transforms):
        before = current
        after = transform.transform_fn(before)
        if not isinstance(after, UploadPayload):
            raise TypeError(f"transform {transform.id} did not return UploadPayload")
        steps.append(
            PipelineStep(
                index=index,
                transform_id=transform.id,
                transform_name=transform.name,
                input_payload=before,
                output_payload=after,
            )
        )
        current = after

    explanation = [
        f"{step.transform_name}：{transform.description}"
        for step, transform in zip(steps, transforms)
    ]
    risks = [transform.risk_note for transform in transforms]
    risks.append(current.notes)
    risks.append(_BASE_NOTE)
    variant = UploadVariant(
        id=_variant_id([transform.id for transform in transforms]),
        transform_chain=[transform.id for transform in transforms],
        filename=current.filename,
        content_type=current.content_type,
        magic_prefix=current.magic_prefix,
        content_template=current.content_template,
        request_skeleton=build_request_skeleton(current),
        explanation=explanation,
        risk_note=unique_join(risks, "；"),
    )
    return PipelineResult(
        base=base,
        steps=steps,
        final=current,
        variant=variant,
        transforms=list(transforms),
    )
