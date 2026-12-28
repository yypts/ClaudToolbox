"""Pure refresh computation run off the UI event loop."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .model import UploadPayload
from .pipeline import PipelineResult, run_pipeline
from .recommender import RecommendationResult, recommend


@dataclass(frozen=True)
class RefreshInputs:
    base: UploadPayload
    transform_ids: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    parser: str


@dataclass
class RefreshOutputs:
    pipeline: PipelineResult | None = None
    recommendation: RecommendationResult | None = None
    errors: list[str] = field(default_factory=list)


def snapshot_payload(payload: UploadPayload) -> UploadPayload:
    """Copy mutable sequence fields before handing a payload to a worker."""
    return replace(
        payload,
        staged_files=list(payload.staged_files),
        race_steps=list(payload.race_steps),
    )


def compute_refresh(registry, inputs: RefreshInputs) -> RefreshOutputs:
    errors: list[str] = []
    transforms = []
    for transform_id in inputs.transform_ids:
        transform = registry.get_transform(transform_id)
        if transform is None:
            errors.append(f"已选技术 id 不在注册表中：{transform_id}")
        else:
            transforms.append(transform)
    result = RefreshOutputs(errors=errors)
    try:
        result.pipeline = run_pipeline(snapshot_payload(inputs.base), transforms)
    except Exception as error:  # defensive: a broken user preset must not kill the UI
        errors.append(f"技术链重算失败：{error}")
    try:
        result.recommendation = recommend(
            registry,
            list(inputs.assumption_ids),
            inputs.parser,
            [transform.id for transform in transforms],
        )
    except Exception as error:
        errors.append(f"推荐计算失败：{error}")
    return result
