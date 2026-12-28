"""Deterministic recommendation engine and conflict checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .browsers.base import BrowserProfile
from .contexts.base import ContextProfile
from .filters_catalog import FilterAssumption
from .registry import Registry
from .transforms.base import Transform

PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
_FLAG_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}


@dataclass(frozen=True)
class Recommendation:
    transform_id: str
    name: str
    category: str
    score: float
    reason: str
    applied: bool = False
    order: int = 0

    def label(self) -> str:
        return f"{self.name} — {self.reason}"


@dataclass(frozen=True)
class RecommendationResult:
    items: tuple[Recommendation, ...] = ()
    selected: tuple[Recommendation, ...] = ()
    conflicts: tuple[str, ...] = ()
    length_exceeded: bool = False
    active_filter_names: tuple[str, ...] = ()

    @property
    def conflict_count(self) -> int:
        return len(self.conflicts)


def _compile(pattern: str, flags_text: str) -> re.Pattern[str] | None:
    flags = 0
    for char in flags_text or "":
        flags |= _FLAG_MAP.get(char, 0)
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None


def _reason_for(
    transform: Transform,
    context: ContextProfile,
    filter_order: list[FilterAssumption],
) -> tuple[float, str]:
    reasons: list[str] = []
    score = 0.0
    if getattr(transform, "is_extension", False):
        score += 60.0
        reasons.append("自定义 YAML 扩展技术（请按授权环境验证）")
    if transform.id in context.recommended_techniques:
        score += 30.0
        reasons.append(f"当前上下文「{context.name}」常用")
    best_filter: tuple[float, str] | None = None
    for active in filter_order:
        if transform.id in active.recommended:
            anchor = 80.0 - active.recommended.index(transform.id) * 3.0
            if best_filter is None or anchor > best_filter[0]:
                best_filter = (anchor, f"假设「{active.name}」优先推荐")
        if active.id in transform.applicable_when:
            extra = 15.0
            score += extra
            if len(reasons) < 2:
                reasons.append(f"匹配假设「{active.name}」")
    if best_filter is not None:
        score += best_filter[0]
        reasons.insert(0, best_filter[1])
    if transform.browser_scope:
        score += 4.0
    score += min(9.0, max(0.0, float(transform.priority) / 10.0))
    if not reasons:
        return 0.0, ""
    # De-duplicate while keeping priority order.
    unique: list[str] = []
    for reason in reasons:
        if reason not in unique:
            unique.append(reason)
    return score, "；".join(unique[:2])


def recommend(
    registry: Registry,
    *,
    context: ContextProfile,
    browser: BrowserProfile,
    selected_ids: Iterable[str],
    active_filters: Iterable[str],
    final_payload: str,
    length_limit: int | None = None,
    baseline_browser: BrowserProfile | None = None,
) -> RecommendationResult:
    del baseline_browser  # reserved for future browser-differential scoring
    selected_tuple = tuple(dict.fromkeys(selected_ids))
    active_ids = set(active_filters)
    filter_order = [item for item in registry.filters if item.id in active_ids]
    filter_by_id = {item.id: item for item in registry.filters}
    context_preferred = set(context.recommended_techniques)

    scored: list[tuple[float, int, Recommendation]] = []
    for order, transform in enumerate(registry.transform_list):
        if transform.id in selected_tuple:
            continue
        if not transform.applies_to_browser(browser.id):
            continue
        explicitly_recommended = any(
            transform.id in active.recommended for active in filter_order
        )
        context_ok = transform.applies_to_context(context.id)
        if not context_ok and not explicitly_recommended:
            continue
        score, reason = _reason_for(transform, context, filter_order)
        if score <= 0 or not reason:
            continue
        if not context_ok:
            score -= 20.0
            reason += "（需确认与当前上下文适配）"
        scored.append(
            (
                score,
                order,
                Recommendation(
                    transform_id=transform.id,
                    name=transform.name,
                    category=transform.category,
                    score=round(score, 2),
                    reason=reason,
                    applied=False,
                    order=order,
                ),
            )
        )
    scored.sort(key=lambda item: (-item[0], item[1]))
    items = tuple(item[2] for item in scored)

    selected_items: list[Recommendation] = []
    transform_order = {tid: index for index, tid in enumerate(registry.transform_order)}
    for transform_id in selected_tuple:
        transform = registry.transforms.get(transform_id)
        if transform is None:
            continue
        selected_items.append(
            Recommendation(
                transform_id=transform.id,
                name=transform.name,
                category=transform.category,
                score=0.0,
                reason="已应用",
                applied=True,
                order=transform_order.get(transform.id, 0),
            )
        )

    conflicts: list[str] = []
    for transform in (registry.transforms.get(tid) for tid in selected_tuple):
        if transform is None:
            continue
        if not transform.applies_to_browser(browser.id):
            suffix = "（仅旧 IE 知识提示）" if transform.legacy_only else ""
            conflicts.append(
                f"「{transform.name}」不适用于当前浏览器「{browser.name}」{suffix}。"
            )

    scan_text = PLACEHOLDER_RE.sub("", final_payload or "")
    for active in filter_order:
        if not active.conflict_pattern:
            continue
        compiled = _compile(active.conflict_pattern, active.conflict_flags)
        if compiled is None:
            continue
        if compiled.search(scan_text):
            conflicts.append(
                active.conflict_note
                or f"输出仍与过滤器假设「{active.name}」冲突，请改用对应技术。"
            )

    length_exceeded = False
    if length_limit and length_limit > 0 and len(final_payload) > length_limit:
        length_exceeded = True
        conflicts.append(
            f"输出长度 {len(final_payload)} 超过设定的长度上限 {length_limit}。"
        )

    # De-duplicate conflict messages while preserving order.
    unique_conflicts = tuple(dict.fromkeys(conflicts))
    return RecommendationResult(
        items=items,
        selected=tuple(selected_items),
        conflicts=unique_conflicts,
        length_exceeded=length_exceeded,
        active_filter_names=tuple(item.name for item in filter_order),
    )


__all__ = [
    "Recommendation",
    "RecommendationResult",
    "recommend",
    "PLACEHOLDER_RE",
]
