"""Assumption-driven recommendation and conflict analysis.

Pure functions over the registry; no I/O and no hard-coded bypass logic (the
knowledge lives on the Transform and Assumption objects).
"""

from __future__ import annotations

from dataclasses import dataclass

from .catalog import Assumption
from .registry import Registry
from .transforms.base import Transform
from .url_utils import parse_url

_NEUTRAL_OUTPUT_PROTOCOLS = {"preserve", "any", "relative", "obfuscated"}


@dataclass(frozen=True)
class Recommendation:
    transform: Transform
    score: int
    reasons: tuple[str, ...]
    matched_assumptions: tuple[str, ...]


@dataclass(frozen=True)
class Conflict:
    assumption_id: str
    assumption_name: str
    subject_id: str
    message: str


@dataclass(frozen=True)
class RecommendationResult:
    items: tuple[Recommendation, ...]
    conflicts: tuple[Conflict, ...]
    rationale: str
    selected_assumptions: tuple[str, ...]


def _transform_conflicts_with(transform: Transform, assumption: Assumption) -> list[str]:
    reasons: list[str] = []
    if assumption.id in transform.blocked_by:
        reasons.append("该技术会产生或依赖此假设中被禁止的字符/条件")
    explicit = {
        protocol
        for protocol in transform.output_protocols
        if protocol not in _NEUTRAL_OUTPUT_PROTOCOLS
    }
    if assumption.allowed_schemes:
        disallowed = sorted(explicit.difference(assumption.allowed_schemes))
        if disallowed:
            reasons.append(f"输出协议 {', '.join(disallowed)} 不在允许列表内")
    if assumption.blocked_schemes:
        blocked = sorted(explicit.intersection(assumption.blocked_schemes))
        if blocked:
            reasons.append(f"输出协议 {', '.join(blocked)} 被该假设禁止")
    return reasons


def _result_conflicts_with(output: str, assumption: Assumption) -> list[str]:
    reasons: list[str] = []
    parsed = parse_url(output)
    scheme = parsed.scheme.lower()
    if assumption.allowed_schemes and scheme and scheme not in assumption.allowed_schemes:
        reasons.append(f"最终协议的 scheme 为 {scheme}，不在允许列表 {', '.join(assumption.allowed_schemes)} 内")
    if assumption.blocked_schemes and scheme in assumption.blocked_schemes:
        reasons.append(f"最终结果仍使用被禁止的协议 {scheme}")
    if assumption.id == "colon_filtered" and parsed.has_authority and ":" in parsed.authority:
        reasons.append("最终 URL 的 authority 中仍含字面冒号（端口或 IPv6）")
    if assumption.length_cap is not None and len(output) > assumption.length_cap:
        reasons.append(f"最终结果长度 {len(output)} 超过内置提示阈值 {assumption.length_cap}")
    return reasons


def _selected_assumptions(registry: Registry, assumption_ids: set[str] | list[str] | tuple[str, ...]) -> list[Assumption]:
    selected = set(assumption_ids)
    return [assumption for assumption in registry.assumptions.values() if assumption.id in selected]


def evaluate_conflicts(
    registry: Registry,
    assumption_ids: set[str] | list[str] | tuple[str, ...],
    chain: list[str] | tuple[str, ...],
    final_output: str,
) -> list[Conflict]:
    selected = _selected_assumptions(registry, assumption_ids)
    conflicts: list[Conflict] = []
    seen: set[tuple[str, str]] = set()

    for assumption in selected:
        for transform_id in chain:
            transform = registry.get(transform_id)
            if transform is None:
                continue
            for detail in _transform_conflicts_with(transform, assumption):
                key = (assumption.id, transform_id)
                if key in seen:
                    continue
                seen.add(key)
                conflicts.append(
                    Conflict(
                        assumption_id=assumption.id,
                        assumption_name=assumption.name,
                        subject_id=transform_id,
                        message=f"假设「{assumption.name}」与已选技术「{transform.name}」冲突：{detail}。",
                    )
                )
        for detail in _result_conflicts_with(final_output, assumption):
            key = (assumption.id, "__result__")
            if key in seen:
                continue
            seen.add(key)
            conflicts.append(
                Conflict(
                    assumption_id=assumption.id,
                    assumption_name=assumption.name,
                    subject_id="__result__",
                    message=f"假设「{assumption.name}」与当前结果冲突：{detail}。",
                )
            )
    return conflicts


def recommend(
    registry: Registry,
    assumption_ids: set[str] | list[str] | tuple[str, ...],
    protocol: str,
    chain: list[str] | tuple[str, ...],
    final_output: str,
) -> RecommendationResult:
    selected = _selected_assumptions(registry, assumption_ids)
    selected_ids = {assumption.id for assumption in selected}
    chain_set = set(chain)
    scope_ids = {transform.id for transform in registry.matching_protocols(protocol)}

    if selected:
        candidates_by_id: dict[str, Transform] = {}
        for assumption in selected:
            for transform in registry.by_assumption.get(assumption.id, []):
                if transform.id in scope_ids and transform.id not in chain_set:
                    candidates_by_id[transform.id] = transform
        candidates = list(candidates_by_id.values())
    else:
        candidates = [
            transform
            for transform in registry.matching_protocols(protocol)
            if transform.id not in chain_set
        ]

    safe_candidates: list[Transform] = []
    for transform in candidates:
        if any(_transform_conflicts_with(transform, assumption) for assumption in selected):
            continue
        safe_candidates.append(transform)

    order = {transform.id: index for index, transform in enumerate(registry.transforms.values())}
    scored: list[Recommendation] = []
    for transform in safe_candidates:
        matched = tuple(aid for aid in transform.applicable_when if aid in selected_ids)
        highlighted = sum(
            1
            for aid in matched
            if (assumption := registry.assumptions.get(aid)) is not None
            and transform.id in assumption.highlights
        )
        score = 100 * len(matched) + 80 * highlighted
        if transform.is_custom:
            score += 5
        if selected:
            if not matched:
                continue
        reasons_list: list[str] = []
        if not selected:
            reasons_list.append("未勾选过滤器假设：按当前协议范围和通用覆盖推荐")
        for aid in matched:
            assumption = registry.assumptions.get(aid)
            if assumption is not None and assumption.reason not in reasons_list:
                reasons_list.append(assumption.reason)
        if transform.is_custom:
            reasons_list.append("来自 ~/.ssrf-tui/transforms.yaml 的自定义技术")
        scored.append(
            Recommendation(
                transform=transform,
                score=score,
                reasons=tuple(reasons_list[:3]),
                matched_assumptions=matched,
            )
        )

    scored.sort(key=lambda item: (-item.score, order.get(item.transform.id, 10_000)))
    if not selected:
        scored = scored[:12]

    conflicts = evaluate_conflicts(registry, assumption_ids, chain, final_output)
    if selected:
        rationale = "推荐依据：" + "；".join(
            f"{assumption.name} → {assumption.reason}" for assumption in selected
        )
    else:
        rationale = "推荐依据：尚未勾选过滤器假设；当前按手动技术链生成。"
    return RecommendationResult(
        items=tuple(scored),
        conflicts=tuple(conflicts),
        rationale=rationale,
        selected_assumptions=tuple(assumption.id for assumption in selected),
    )
