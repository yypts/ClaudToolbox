"""Score transforms against filter hypotheses and surface conflicts."""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import FilterAssumption, UploadTransform


@dataclass
class Recommendation:
    transform: UploadTransform
    score: int
    reasons: list[str] = field(default_factory=list)
    applied: bool = False
    relevant: bool = False


@dataclass
class ConflictWarning:
    message: str
    assumption_ids: list[str] = field(default_factory=list)
    transform_ids: list[str] = field(default_factory=list)


@dataclass
class RecommendationResult:
    items: list[Recommendation]
    warnings: list[ConflictWarning]
    selected_assumptions: list[str]
    parser: str


def _assumption_label(assumption: FilterAssumption) -> str:
    return f"假设「{assumption.name}」"


def selected_assumption_objects(registry, selected_ids: list[str]) -> list[FilterAssumption]:
    return [registry.assumptions[item] for item in selected_ids if item in registry.assumptions]


def conflict_warnings(registry, selected_assumption_ids: list[str], applied_ids: list[str]) -> list[ConflictWarning]:
    """Return assumption/assumption and assumption/transform conflict warnings."""
    selected = set(selected_assumption_ids)
    applied = set(applied_ids)
    warnings: list[ConflictWarning] = []
    seen: set[tuple[str, ...]] = set()
    for assumption_id in selected_assumption_ids:
        assumption = registry.assumptions.get(assumption_id)
        if assumption is None:
            continue
        for other_id in assumption.conflicts_with:
            if other_id in selected:
                key = ("assumption",) + tuple(sorted((assumption_id, other_id)))
                if key in seen:
                    continue
                seen.add(key)
                warnings.append(
                    ConflictWarning(
                        message=assumption.conflict_message
                        or f"{assumption.name} 与 {other_id} 两个过滤器假设同时启用，可能互相矛盾。",
                        assumption_ids=[assumption_id, other_id],
                    )
                )
        for transform_id in assumption.conflicts_with_transforms:
            if transform_id in applied:
                key = ("transform", assumption_id, transform_id)
                if key in seen:
                    continue
                seen.add(key)
                warnings.append(
                    ConflictWarning(
                        message=assumption.conflict_message
                        or f"{assumption.name} 与已选技术 {transform_id} 存在冲突。",
                        assumption_ids=[assumption_id],
                        transform_ids=[transform_id],
                    )
                )
    return warnings


def _is_conflicting(registry, selected_ids: list[str], transform_id: str) -> bool:
    for assumption_id in selected_ids:
        assumption = registry.assumptions.get(assumption_id)
        if assumption and transform_id in assumption.conflicts_with_transforms:
            return True
    return False


def recommend(
    registry,
    selected_assumption_ids: list[str],
    parser: str,
    applied_ids: list[str],
) -> RecommendationResult:
    """Score all transforms; applied items are kept but sorted last."""
    selected = [item for item in selected_assumption_ids if item in registry.assumptions]
    assumptions = [registry.assumptions[item] for item in selected]
    applied = set(applied_ids)
    items: list[Recommendation] = []

    for transform in registry.transforms.values():
        if _is_conflicting(registry, selected, transform.id):
            continue
        score = 0
        reasons: list[str] = []
        recommended = False
        applicable = False
        for assumption in assumptions:
            if transform.id in assumption.recommended_transforms:
                rank = assumption.recommended_transforms.index(transform.id)
                score += 90 - min(rank, 20) * 2
                reason = f"{_assumption_label(assumption)} 推荐"
                if reason not in reasons:
                    reasons.append(reason)
                recommended = True
            elif assumption.id in transform.applicable_when:
                score += 7
                reason = f"适用{_assumption_label(assumption)}"
                if reason not in reasons:
                    reasons.append(reason)
                applicable = True
        if not reasons and not assumptions:
            # A useful baseline when no hypothesis is selected yet.
            score += 1
            reasons.append("通用候选")
        if parser in transform.parser_scope:
            score += 6
        elif parser and parser not in transform.parser_scope:
            score -= 3
        if transform.id in applied:
            score -= 10_000
        items.append(
            Recommendation(
                transform=transform,
                score=score,
                reasons=reasons,
                applied=transform.id in applied,
                relevant=(recommended or applicable) if assumptions else True,
            )
        )

    order = {transform_id: index for index, transform_id in enumerate(registry.transforms)}
    items.sort(
        key=lambda item: (
            item.applied,
            -item.score,
            order.get(item.transform.id, 10_000),
        )
    )
    warnings = conflict_warnings(registry, selected, list(applied_ids))
    return RecommendationResult(
        items=items,
        warnings=warnings,
        selected_assumptions=list(selected),
        parser=parser,
    )
