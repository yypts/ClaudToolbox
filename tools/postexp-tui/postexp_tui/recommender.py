"""Recommendation engine.

Recommendations are deterministic, local metadata calculations.  They never
probe or fingerprint a target; they only rank built-in skeletons according to
the selected service/stage, echo way and hypothetical filter assumptions.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

from .assumptions import assumption_conflict
from .constants import STAGES
from .models import (
    EchoPreset,
    FilterAssumption,
    PresetBase,
    VectorPreset,
)
from .placeholders import dedupe
from .registry import Registry

__all__ = ["Recommendation", "RecommendationReport", "Recommender"]


@dataclass(frozen=True)
class Recommendation:
    preset: PresetBase
    score: float
    applicable: bool
    reasons: tuple[str, ...] = ()
    conflicts: tuple[FilterAssumption, ...] = ()

    @property
    def conflict_ids(self) -> tuple[str, ...]:
        return tuple(assumption.id for assumption in self.conflicts)


@dataclass
class RecommendationReport:
    service_id: str
    stage: str
    echo_mode: str
    done: tuple[str, ...] = ()
    alternatives: list[Recommendation] = field(default_factory=list)
    echoes: list[Recommendation] = field(default_factory=list)
    selected_assumptions: list[FilterAssumption] = field(default_factory=list)
    applied_conflicts: list[str] = field(default_factory=list)
    echo_conflicts: list[str] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)

    @property
    def warnings(self) -> list[str]:
        return list(dedupe(self.applied_conflicts + self.echo_conflicts))

    @property
    def applicable_vectors(self) -> list[Recommendation]:
        return [rec for rec in self.alternatives if rec.applicable]

    @property
    def conflicting_vectors(self) -> list[Recommendation]:
        return [rec for rec in self.alternatives if not rec.applicable]

    @property
    def applicable_echoes(self) -> list[Recommendation]:
        return [rec for rec in self.echoes if rec.applicable]

    @property
    def conflicting_echoes(self) -> list[Recommendation]:
        return [rec for rec in self.echoes if not rec.applicable]


class Recommender:
    def __init__(self, registry: Registry) -> None:
        self.registry = registry

    # ------------------------------------------------------------------
    def _selected(self, assumption_ids: Iterable[str]) -> list[FilterAssumption]:
        selected: list[FilterAssumption] = []
        for assumption_id in assumption_ids:
            assumption = self.registry.assumptions.get(assumption_id)
            if assumption is not None:
                selected.append(assumption)
        return selected

    @staticmethod
    def _conflicts_for(preset: PresetBase, selected: Sequence[FilterAssumption]) -> tuple[FilterAssumption, ...]:
        return tuple(a for a in selected if assumption_conflict(preset, a))

    # ------------------------------------------------------------------
    def vector_recommendations(
        self,
        service_id: str,
        stage: str,
        selected_ids: Iterable[str] = (),
    ) -> list[Recommendation]:
        selected = self._selected(selected_ids)
        stage_label = STAGES.get(stage, stage)
        result: list[Recommendation] = []
        for vector in self.registry.vectors_for(service_id):
            if vector.note_only or not vector.skeleton.strip():
                continue
            conflicts = self._conflicts_for(vector, selected)
            applicable = not conflicts
            score = vector.priority + (4.0 if vector.stage == stage else 0.0)
            reasons: list[str] = []
            if vector.stage == stage:
                reasons.append(f"当前阶段为「{stage_label}」")
            for assumption in selected:
                if assumption.id in vector.applicable_when and not conflicts:
                    score += 10.0
                    reasons.append(f"适用假设：{assumption.name}")
            if conflicts:
                score -= 100.0
                for assumption in conflicts:
                    reasons.append(f"与假设冲突：{assumption.name}")
            elif selected:
                score += 1.0
                if not any(a.id in vector.applicable_when for a in selected):
                    reasons.append("与已选假设不冲突")
            result.append(
                Recommendation(
                    preset=vector,
                    score=round(score, 3),
                    applicable=applicable,
                    reasons=tuple(reasons),
                    conflicts=conflicts,
                )
            )
        result.sort(
            key=lambda rec: (
                0 if rec.applicable else 1,
                -rec.score,
                -getattr(rec.preset, "priority", 0.0),
            )
        )
        return result

    # ------------------------------------------------------------------
    def echo_recommendations(
        self,
        echo_mode: str,
        selected_ids: Iterable[str] = (),
    ) -> list[Recommendation]:
        selected = self._selected(selected_ids)
        result: list[Recommendation] = []
        for preset in self.registry.echoes.values():
            conflicts = self._conflicts_for(preset, selected)
            applicable = not conflicts
            score = getattr(preset, "priority", 0.0) + (3.0 if preset.mode == echo_mode else 0.0)
            reasons: list[str] = []
            if preset.mode == echo_mode:
                reasons.append("与当前回显方式一致")
            for assumption in selected:
                if assumption.id in preset.applicable_when and not conflicts:
                    score += 10.0
                    reasons.append(f"适用假设：{assumption.name}")
            if conflicts:
                score -= 100.0
                for assumption in conflicts:
                    reasons.append(f"与假设冲突：{assumption.name}")
            elif selected:
                score += 1.0
                if not any(a.id in preset.applicable_when for a in selected):
                    reasons.append("与已选假设不冲突")
            result.append(
                Recommendation(
                    preset=preset,
                    score=round(score, 3),
                    applicable=applicable,
                    reasons=tuple(reasons),
                    conflicts=conflicts,
                )
            )
        result.sort(
            key=lambda rec: (
                0 if rec.applicable else 1,
                -rec.score,
            )
        )
        return result

    # ------------------------------------------------------------------
    def applied_conflict_messages(
        self, presets: Iterable[PresetBase], selected_ids: Iterable[str]
    ) -> list[str]:
        selected = self._selected(selected_ids)
        messages: list[str] = []
        for preset in presets:
            for assumption in selected:
                if assumption_conflict(preset, assumption):
                    note = assumption.conflict_note or f"{assumption.name} 假设下该骨架不适用"
                    messages.append(f"{note}（{preset.id}）")
        return list(dedupe(messages))

    def echo_conflict_messages(
        self, echo_mode: str, selected_ids: Iterable[str]
    ) -> list[str]:
        layer = self.registry.echo_layer_presets(echo_mode)
        messages: list[str] = []
        for preset in layer:
            messages.extend(self.applied_conflict_messages([preset], selected_ids))
        return list(dedupe(messages))

    # ------------------------------------------------------------------
    def report(
        self,
        service_id: str,
        stage: str,
        echo_mode: str,
        selected_ids: Iterable[str] = (),
        applied_presets: Iterable[PresetBase] = (),
    ) -> RecommendationReport:
        selected_list = list(selected_ids)
        selected = self._selected(selected_list)
        vectors = self.vector_recommendations(service_id, stage, selected_list)
        echoes = self.echo_recommendations(echo_mode, selected_list)
        applied = list(applied_presets)
        report = RecommendationReport(
            service_id=service_id,
            stage=stage,
            echo_mode=echo_mode,
            alternatives=vectors,
            echoes=echoes,
            selected_assumptions=selected,
            applied_conflicts=self.applied_conflict_messages(applied, selected_list),
            echo_conflicts=self.echo_conflict_messages(echo_mode, selected_list),
        )
        report.caveats = [
            f"{assumption.name}：{assumption.description}"
            for assumption in selected
            if assumption.caveat_only
        ]
        return report
