"""Recommendation and conflict analysis driven entirely by registry metadata."""

from __future__ import annotations

from dataclasses import dataclass

from .filters import FILTER_BY_ID, FILTER_IDS, FILTERS
from .obfuscators.base import ObfuscationError, Obfuscator
from .registry import Registry
from .scope import (
    CONCRETE_FILTER_IDS,
    FilterScope,
    concrete_violation,
    extract_fragments,
    get_scope,
    stage_texts,
)


@dataclass(frozen=True)
class Recommendation:
    technique_id: str
    name: str
    category: str
    reasons: tuple[str, ...]
    estimated_length: int | None
    shell_ok: bool
    priority: float


@dataclass(frozen=True)
class RecommendationResult:
    active_filters: tuple[str, ...]
    shell: str
    items: tuple[Recommendation, ...]
    caveats: tuple[str, ...]


class Recommender:
    def __init__(self, registry: Registry) -> None:
        self.registry = registry
        self._order = {item.id: index for index, item in enumerate(registry.obfuscators)}

    # ------------------------------------------------------------------
    def recommend(
        self,
        active_filters: list[str] | tuple[str, ...],
        shell: str,
        command: str = "",
        length_limit: int = 160,
        filter_scopes: dict[str, FilterScope] | None = None,
    ) -> RecommendationResult:
        active = [fid for fid in FILTER_IDS if fid in set(active_filters)]
        if not active:
            return RecommendationResult((), shell, (), ())

        active_set = set(active)
        recommendations: list[Recommendation] = []
        for instance in self.registry.obfuscators:
            reasons = tuple(fid for fid in active if fid in instance.applicable_when)
            if not reasons:
                continue
            if any(fid in active_set for fid in instance.avoid_when):
                continue
            estimated_length: int | None = None
            if command:
                try:
                    trial = instance.obfuscate(command)
                except ObfuscationError:
                    # It cannot be applied to the current command, so offering
                    # one-click apply would only produce an error.
                    continue
                estimated_length = len(trial)
            shell_ok = shell in instance.shell_compatibility
            rank_sum = sum(instance.recommend_ranks.get(fid, 50) for fid in reasons)
            priority = -1000.0 * len(reasons) + rank_sum
            if not shell_ok:
                priority += 2000.0 - 25.0
            else:
                priority -= 25.0
            if "length_limit" in active_set and estimated_length is not None:
                priority += estimated_length * 0.25
            recommendations.append(
                Recommendation(
                    technique_id=instance.id,
                    name=instance.name,
                    category=instance.category,
                    reasons=reasons,
                    estimated_length=estimated_length,
                    shell_ok=shell_ok,
                    priority=priority,
                )
            )
        recommendations.sort(key=lambda rec: (rec.priority, self._order.get(rec.technique_id, 10**9)))
        caveats = tuple(
            f"{FILTER_BY_ID[fid].name}（{get_scope(fid, filter_scopes).label}）：{FILTER_BY_ID[fid].advice}"
            for fid in active
        )
        return RecommendationResult(tuple(active), shell, tuple(recommendations), caveats)

    # ------------------------------------------------------------------
    def analyze_conflicts(
        self,
        chain: list[str] | tuple[str, ...],
        active_filters: list[str] | tuple[str, ...],
        final: str,
        *,
        length_limit: int = 160,
        filter_scopes: dict[str, FilterScope] | None = None,
        source: str | None = None,
        step_outputs: list[str] | None = None,
    ) -> list[str]:
        """Check active rules within each rule's fragment and stage scope.

        Concrete rules (literal characters, quotes, digits and length) inspect
        the selected fragment of the selected pipeline stage(s). Abstract rules
        (keyword/command/path blacklists, regex, case sensitivity) use the
        technique coverage metadata instead, because there is no concrete pattern
        to search for in generated text.
        """
        active = [fid for fid in FILTER_IDS if fid in set(active_filters)]
        if not active:
            return []
        warnings: list[str] = []
        techniques = [self.registry.get(tid) for tid in chain]
        techniques = [item for item in techniques if item is not None]

        coverage_checks = {
            "keyword_blacklist": "当前技术链未声明处理关键字黑名单，明文关键字可能仍然可见。",
            "command_blacklist": "当前技术链未声明处理命令名黑名单，命令名可能仍然可见。",
            "path_blacklist": "当前技术链未声明处理路径黑名单，路径可能仍然可见。",
            "case_sensitive": "当前技术链未声明大小写变换，大小写敏感规则可能仍会命中。",
        }

        for fid in active:
            scope = get_scope(fid, filter_scopes)
            friendly = FILTER_BY_ID[fid].name
            if fid in CONCRETE_FILTER_IDS:
                failures: list[tuple[str, str]] = []
                for stage in stage_texts(
                    scope,
                    final=final,
                    source=source,
                    step_outputs=step_outputs,
                ):
                    fragments = extract_fragments(stage.text, scope.fragment)
                    violation = concrete_violation(
                        fid,
                        fragments,
                        length_limit=length_limit,
                    )
                    if violation is not None:
                        failures.append((stage.label, violation))
                if not failures:
                    continue
                # Attribute the conflict to selected techniques when the rule is
                # enforced after transformations. For original-input or
                # all-stage scopes the source itself may be the cause, so a
                # generic scope-aware warning is clearer.
                conflicting = [
                    instance for instance in techniques if fid in instance.avoid_when
                ] if scope.stage in ("final", "each_step") else []
                details = "；".join(
                    f"{label}：{description}" for label, description in failures[:2]
                )
                if len(failures) > 2:
                    details += f"；等共 {len(failures)} 个阶段"
                if conflicting:
                    for instance in conflicting:
                        warnings.append(
                            f"「{instance.name}」与「{friendly}」冲突"
                            f"（{scope.label}；{details}）。"
                        )
                else:
                    warnings.append(
                        f"「{friendly}」在“{scope.label}”中仍命中：{details}。"
                    )
                continue

            if fid in coverage_checks and scope.stage != "original":
                if not any(fid in instance.applicable_when for instance in techniques):
                    warnings.append(
                        f"「{friendly}」（{scope.label}）：{coverage_checks[fid]}"
                    )

        # Stable de-duplication.
        seen: set[str] = set()
        unique: list[str] = []
        for item in warnings:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        return unique

    # ------------------------------------------------------------------
    def shell_warnings(self, chain: list[str] | tuple[str, ...], shell: str) -> list[str]:
        """Warnings for selected techniques that the current Shell cannot parse."""
        messages: list[str] = []
        for tid in chain:
            instance = self.registry.get(tid)
            if instance is None or shell in instance.shell_compatibility:
                continue
            messages.append(
                f"「{instance.name}」不兼容 {shell}（仅支持 {', '.join(instance.shell_compatibility)}）。"
            )
        return messages


__all__ = ["Recommender", "Recommendation", "RecommendationResult", "FILTERS", "Obfuscator"]
