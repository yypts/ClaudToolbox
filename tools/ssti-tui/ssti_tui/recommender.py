"""Rule-based recommendations and conflict warnings for deformation chains."""

from __future__ import annotations

from .models import Assumption, ContextMode, Recommendation
from .registry import Registry

DEFAULT_LENGTH_LIMIT = 100
DEFAULT_GENERIC_TRANSFORMS = (
    "url_encode",
    "whitespace_compact",
    "quote_replace",
    "bracket_access",
    "attr_filter",
    "string_concat",
)


class Recommender:
    def __init__(self, registry: Registry) -> None:
        self.registry = registry

    def _active(self, ids: tuple[str, ...] | list[str] | set[str]) -> list[Assumption]:
        result: list[Assumption] = []
        for assumption_id in ids:
            assumption = self.registry.assumptions.get(assumption_id)
            if assumption is not None:
                result.append(assumption)
        return result

    def recommend_transforms(
        self,
        engine_id: str,
        context_id: str,
        active_assumptions: tuple[str, ...] | list[str] | set[str] = (),
        applied_ids: tuple[str, ...] | list[str] = (),
    ) -> list[Recommendation]:
        engine = self.registry.get_engine(engine_id)
        context = self.registry.contexts.get(context_id)
        if context is None:
            return []
        active = self._active(active_assumptions)
        applied = set(applied_ids)
        scores: dict[str, int] = {}
        reasons: dict[str, list[str]] = {}
        assumptions_for: dict[str, list[str]] = {}

        def add(transform_id: str, points: int, reason: str) -> None:
            transform = self.registry.get_transform(transform_id)
            if transform is None:
                return
            scores[transform_id] = scores.get(transform_id, 0) + points
            reasons.setdefault(transform_id, [])
            if reason not in reasons[transform_id]:
                reasons[transform_id].append(reason)

        for assumption in active:
            for transform_id in assumption.recommended:
                add(transform_id, 20, f"假设『{assumption.name}』推荐")
                assumptions_for.setdefault(transform_id, []).append(assumption.name)
        for transform_id in context.recommended_transforms:
            add(transform_id, 12, f"上下文『{context.name}』推荐")
        for transform in self.registry.ordered_transforms():
            if transform.id not in scores:
                continue
            for assumption in active:
                if assumption.id in transform.tags:
                    add(transform.id, 16, f"技术标签匹配假设『{assumption.name}』")
        # Custom rules are always shown (when compatible) so user presets are
        # visible even before an assumption selects them.
        for transform in self.registry.ordered_transforms():
            if transform.source == "custom":
                add(transform.id, 3, "自定义预设（未匹配假设时也列入）")
                for assumption in active:
                    if assumption.id in transform.tags:
                        add(transform.id, 16, f"自定义标签匹配假设『{assumption.name}』")
        # Keep a small baseline list so the panel is useful before any
        # assumption is checked.  These are still filtered by engine/context.
        for transform_id in DEFAULT_GENERIC_TRANSFORMS:
            add(transform_id, 2, "通用变形候选")

        result: list[Recommendation] = []
        for transform_id, score in scores.items():
            transform = self.registry.get_transform(transform_id)
            if transform is None:
                continue
            if not transform.matches_engine(engine):
                continue
            if not transform.matches_context(context_id):
                continue
            reason = "；".join(reasons.get(transform_id, [])) or "通用候选"
            result.append(
                Recommendation(
                    kind="transform",
                    id=transform.id,
                    name=transform.name,
                    reason=reason,
                    score=score,
                    note=transform.risk_note,
                    applied=transform.id in applied,
                )
            )
        result.sort(key=lambda item: (item.applied, -item.score, item.name))
        return result

    def recommend_chains(
        self,
        engine_id: str,
        active_assumptions: tuple[str, ...] | list[str] | set[str] = (),
    ) -> list[Recommendation]:
        engine = self.registry.get_engine(engine_id)
        active = self._active(active_assumptions)
        scores: dict[str, int] = {}
        reasons: dict[str, list[str]] = {}
        for assumption in active:
            for chain_id in assumption.recommended_chains:
                chain = self.registry.get_chain(chain_id)
                if chain is None:
                    continue
                if not self.registry.chain_matches_engine(chain, engine):
                    continue
                scores[chain_id] = scores.get(chain_id, 0) + 20
                reasons.setdefault(chain_id, [])
                reason = f"假设『{assumption.name}』推荐"
                if reason not in reasons[chain_id]:
                    reasons[chain_id].append(reason)
        result: list[Recommendation] = []
        for chain_id, score in scores.items():
            chain = self.registry.get_chain(chain_id)
            if chain is None:
                continue
            note_parts: list[str] = []
            if chain.prerequisites:
                note_parts.append("前置：" + "；".join(chain.prerequisites))
            note_parts.append(chain.limitations)
            if chain.risk_note:
                note_parts.append("风险：" + chain.risk_note)
            result.append(
                Recommendation(
                    kind="chain",
                    id=chain.id,
                    name=chain.name,
                    reason="；".join(reasons.get(chain_id, [])),
                    score=score,
                    note=" · ".join(note_parts),
                )
            )
        result.sort(key=lambda item: (-item.score, item.name))
        return result

    def conflict_messages(
        self,
        engine_id: str,
        context_id: str,
        active_assumptions: tuple[str, ...] | list[str] | set[str],
        applied_ids: tuple[str, ...] | list[str],
        *,
        final_text: str = "",
        length_limit: int = DEFAULT_LENGTH_LIMIT,
    ) -> list[str]:
        engine = self.registry.get_engine(engine_id)
        context = self.registry.contexts.get(context_id)
        active = self._active(active_assumptions)
        applied = set(applied_ids)
        messages: list[str] = []

        def remember(message: str) -> None:
            if message not in messages:
                messages.append(message)

        for assumption in active:
            for conflict_id in assumption.conflicts:
                if conflict_id not in applied:
                    continue
                conflict = self.registry.get_transform(conflict_id)
                name = conflict.name if conflict else conflict_id
                reminder = assumption.note
                remember(
                    f"冲突：假设『{assumption.name}』与已应用技术『{name}』冲突。{reminder}"
                )
        for transform_id in applied_ids:
            transform = self.registry.get_transform(transform_id)
            if transform is None:
                continue
            if not transform.matches_engine(engine):
                scope = "、".join(transform.engine_scope)
                remember(
                    f"兼容性：技术『{transform.name}』声明范围（{scope}）不包含当前引擎 {engine.name}。"
                )
            if context is not None and not transform.matches_context(context.id):
                scope = "、".join(transform.context_scope)
                remember(
                    f"上下文：技术『{transform.name}』声明上下文（{scope}）不包含『{context.name}』。"
                )
        if "length_limit" in set(active_assumptions) and len(final_text) > length_limit:
            remember(
                f"长度限制：当前变体 {len(final_text)} 字符，超过自检阈值 {length_limit}；请缩短技术链或骨架。"
            )
        return messages

    def assumption_is_active(self, assumption_ids: tuple[str, ...] | list[str] | set[str], assumption_id: str) -> bool:
        return assumption_id in set(assumption_ids)


__all__ = ["DEFAULT_LENGTH_LIMIT", "Recommender"]
