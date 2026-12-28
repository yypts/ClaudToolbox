"""Preset registry and indexes.

The registry is the single source of truth for the UI and engines.  It indexes
services, vectors, echo presets, post-stage presets, templates, strategies and
filter assumptions by service, stage, category, applicable_when and kind.
"""
from __future__ import annotations

import re
from typing import Iterable, Iterator

from .constants import STAGE_ORDER, STAGES
from .models import (
    EchoPreset,
    FilterAssumption,
    PostStagePreset,
    PresetBase,
    ServiceProfile,
    StrategyPreset,
    TemplatePreset,
    VectorPreset,
)
from .placeholders import fuzzy_match, fuzzy_score, normalize_skeleton, ordered_placeholder_spans

__all__ = ["Registry"]


def _add_to(mapping: dict, key, value) -> None:
    mapping.setdefault(key, []).append(value)


class Registry:
    def __init__(self) -> None:
        self.services: dict[str, ServiceProfile] = {}
        self.vectors: dict[str, VectorPreset] = {}
        self.echoes: dict[str, EchoPreset] = {}
        self.poststage: dict[str, PostStagePreset] = {}
        self.templates: dict[str, TemplatePreset] = {}
        self.strategies: dict[str, StrategyPreset] = {}
        self.assumptions: dict[str, FilterAssumption] = {}
        self.load_warnings: list[str] = []

        # Indexes rebuilt by rebuild_indexes().
        self.vectors_by_service: dict[str, list[VectorPreset]] = {}
        self.vectors_by_service_stage: dict[tuple[str, str], list[VectorPreset]] = {}
        self.vectors_by_stage: dict[str, list[VectorPreset]] = {}
        self.vectors_by_category: dict[str, list[VectorPreset]] = {}
        self.vectors_by_applicable_when: dict[str, list[VectorPreset]] = {}
        self.echoes_by_mode: dict[str, list[EchoPreset]] = {}
        self.echoes_by_applicable_when: dict[str, list[EchoPreset]] = {}
        self.poststage_by_stage: dict[str, list[PostStagePreset]] = {}
        self.poststage_by_applicable_when: dict[str, list[PostStagePreset]] = {}
        self.templates_by_service_stage: dict[tuple[str, str], list[TemplatePreset]] = {}
        self.templates_by_service: dict[str, list[TemplatePreset]] = {}
        self.strategies_by_service: dict[str, list[StrategyPreset]] = {}
        self.by_kind: dict[str, list[PresetBase]] = {}
        self.probe_index: list[tuple[str, str, re.Pattern[str]]] = []
        self.assumptions_by_id: dict[str, FilterAssumption] = {}

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------
    def register_service(self, service: ServiceProfile) -> None:
        self.services[service.id] = service

    def add_vector(self, preset: VectorPreset) -> None:
        self.vectors[preset.id] = preset

    def add_echo(self, preset: EchoPreset) -> None:
        self.echoes[preset.id] = preset

    def add_poststage(self, preset: PostStagePreset) -> None:
        self.poststage[preset.id] = preset

    def add_template(self, preset: TemplatePreset) -> None:
        self.templates[preset.id] = preset

    def add_strategy(self, preset: StrategyPreset) -> None:
        self.strategies[preset.id] = preset

    def add_assumption(self, assumption: FilterAssumption) -> None:
        self.assumptions[assumption.id] = assumption
        self.assumptions_by_id[assumption.id] = assumption

    # ------------------------------------------------------------------
    # Indexes
    # ------------------------------------------------------------------
    def rebuild_indexes(self) -> None:
        self.vectors_by_service = {}
        self.vectors_by_service_stage = {}
        self.vectors_by_stage = {}
        self.vectors_by_category = {}
        self.vectors_by_applicable_when = {}
        self.echoes_by_mode = {}
        self.echoes_by_applicable_when = {}
        self.poststage_by_stage = {}
        self.poststage_by_applicable_when = {}
        self.templates_by_service_stage = {}
        self.templates_by_service = {}
        self.strategies_by_service = {}
        self.by_kind = {"vector": [], "echo": [], "poststage": [], "template": []}
        self.probe_index = []
        self.assumptions_by_id = dict(self.assumptions)

        for vector in self.vectors.values():
            _add_to(self.vectors_by_service, vector.service_scope, vector)
            _add_to(self.vectors_by_service_stage, (vector.service_scope, vector.stage), vector)
            _add_to(self.vectors_by_stage, vector.stage, vector)
            _add_to(self.vectors_by_category, vector.category, vector)
            for assumption_id in vector.applicable_when:
                _add_to(self.vectors_by_applicable_when, assumption_id, vector)
            self.by_kind["vector"].append(vector)

        for preset in self.echoes.values():
            _add_to(self.echoes_by_mode, preset.mode, preset)
            for assumption_id in preset.applicable_when:
                _add_to(self.echoes_by_applicable_when, assumption_id, preset)
            self.by_kind["echo"].append(preset)

        for preset in self.poststage.values():
            _add_to(self.poststage_by_stage, preset.stage, preset)
            for assumption_id in preset.applicable_when:
                _add_to(self.poststage_by_applicable_when, assumption_id, preset)
            self.by_kind["poststage"].append(preset)

        for preset in self.templates.values():
            _add_to(self.templates_by_service_stage, (preset.service_scope, preset.stage), preset)
            _add_to(self.templates_by_service, preset.service_scope, preset)
            self.by_kind["template"].append(preset)

        for preset in self.strategies.values():
            _add_to(self.strategies_by_service, preset.service_scope, preset)

        for service in self.services.values():
            for probe in service.probe_skeletons():
                self.probe_index.append(
                    (normalize_skeleton(probe), service.id, self._probe_pattern(probe))
                )

    @staticmethod
    def _probe_pattern(probe: str) -> re.Pattern[str]:
        """Compile a probe placeholder pattern for fingerprint hints only."""
        parts: list[str] = []
        last = 0
        for match in re.finditer(r"\{[A-Z][A-Z0-9_]*\}", probe):
            parts.append(re.escape(probe[last : match.start()]))
            parts.append(r'(?:"[^"]*"|\'[^\']*\'|[^\s]+)')
            last = match.end()
        parts.append(re.escape(probe[last:]))
        return re.compile(r"^\s*" + "".join(parts) + r"\s*$", re.IGNORECASE)

    # ------------------------------------------------------------------
    # Accessors and grouping
    # ------------------------------------------------------------------
    def service(self, service_id: str) -> ServiceProfile | None:
        return self.services.get(service_id)

    def service_ids(self) -> list[str]:
        return list(self.services)

    def service_names(self) -> list[tuple[str, str]]:
        return [(service.name, service.id) for service in self.services.values()]

    def vectors_for(self, service_id: str, stage: str | None = None) -> list[VectorPreset]:
        if stage is None:
            return list(self.vectors_by_service.get(service_id, []))
        return list(self.vectors_by_service_stage.get((service_id, stage), []))

    def ordered_vector_groups(self, service_id: str, current_stage: str) -> list[tuple[str, list[VectorPreset]]]:
        """Group a service's vectors by stage, current stage first."""
        groups: list[tuple[str, list[VectorPreset]]] = []
        stages = [current_stage] + [s for s in STAGE_ORDER if s != current_stage]
        for stage in stages:
            items = self.vectors_for(service_id, stage)
            if items:
                groups.append((stage, items))
        return groups

    def has_vectors_in_stage(self, service_id: str, stage: str) -> bool:
        return bool(self.vectors_by_service_stage.get((service_id, stage)))

    def stages_for_service(self, service_id: str) -> list[str]:
        return [stage for stage in STAGE_ORDER if self.has_vectors_in_stage(service_id, stage)]

    def first_stage_for(self, service_id: str) -> str:
        stages = self.stages_for_service(service_id)
        return stages[0] if stages else "probe"

    def templates_for_completion(self, service_id: str, stage: str) -> list[TemplatePreset]:
        """Strictly current service (plus generic) and current stage, for completion."""
        result: list[TemplatePreset] = []
        for scope in (service_id, "generic"):
            if scope == service_id == "generic":
                continue
            result.extend(self.templates_by_service_stage.get((scope, stage), []))
        return [t for t in result if not t.note_only]

    def templates_for(self, service_id: str, stage: str | None = None) -> list[TemplatePreset]:
        """Panel listing: service-specific + generic, optionally one stage."""
        scopes = [service_id]
        if service_id != "generic":
            scopes.append("generic")
        result: list[TemplatePreset] = []
        for scope in scopes:
            for preset in self.templates_by_service.get(scope, []):
                if stage is None or preset.stage == stage:
                    result.append(preset)
        return result

    def ordered_template_groups(
        self, service_id: str, current_stage: str
    ) -> list[tuple[str, list[TemplatePreset]]]:
        groups: list[tuple[str, list[TemplatePreset]]] = []
        for stage in [current_stage] + [s for s in STAGE_ORDER if s != current_stage]:
            items = self.templates_for(service_id, stage)
            if items:
                groups.append((stage, items))
        return groups

    def echo_layer_presets(self, mode: str) -> list[EchoPreset]:
        return [
            preset
            for preset in self.echoes_by_mode.get(mode, [])
            if preset.include_in_layer and preset.skeleton.strip()
        ]

    def echo_layer_text(self, mode: str) -> str:
        """Skeleton text appended by the selected echo way.

        ``direct`` and ``none`` do not append a layer to the preview; the most
        direct way is already the command itself, and ``none`` explicitly adds
        nothing.  Other modes contribute their layer presets in registry order.
        """
        if mode in ("direct", "none"):
            return ""
        blocks = [preset.skeleton.strip("\n") for preset in self.echo_layer_presets(mode)]
        return "\n".join(block for block in blocks if block.strip())

    def resolve(self, preset_id: str) -> PresetBase | None:
        for table in (self.vectors, self.echoes, self.poststage, self.templates):
            preset = table.get(preset_id)
            if preset is not None:
                return preset
        return None

    def resolve_many(self, ids: Iterable[str]) -> list[PresetBase]:
        result: list[PresetBase] = []
        for preset_id in ids:
            preset = self.resolve(preset_id)
            if preset is not None:
                result.append(preset)
        return result

    def all_chain_presets(self) -> Iterator[PresetBase]:
        yield from self.vectors.values()
        yield from self.echoes.values()
        yield from self.poststage.values()
        yield from self.templates.values()

    def assumptions_in_order(self) -> list[FilterAssumption]:
        return list(self.assumptions.values())

    # ------------------------------------------------------------------
    # Search (local, metadata-only)
    # ------------------------------------------------------------------
    def _service_name(self, service_id: str) -> str:
        service = self.services.get(service_id)
        return service.name if service else service_id

    def search_vectors(self, query: str) -> list[VectorPreset]:
        if not query.strip():
            return []
        scored = []
        for vector in self.vectors.values():
            haystack = (
                vector.id, vector.name, self._service_name(vector.service_scope), vector.service_scope,
                STAGES.get(vector.stage, vector.stage), vector.category, vector.description, vector.skeleton,
            )
            if fuzzy_match(query, *haystack):
                scored.append((fuzzy_score(query, vector.id, vector.name, vector.description), vector))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [vector for _, vector in scored]

    def search_templates(self, query: str) -> list[TemplatePreset]:
        if not query.strip():
            return []
        scored = []
        for preset in self.templates.values():
            haystack = (
                preset.id, preset.name, self._service_name(preset.service_scope), preset.service_scope,
                STAGES.get(preset.stage, preset.stage), preset.category, preset.description, preset.skeleton,
            )
            if fuzzy_match(query, *haystack):
                scored.append((fuzzy_score(query, preset.id, preset.name, preset.description), preset))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [preset for _, preset in scored]

    def search_strategies(self, query: str) -> list[StrategyPreset]:
        if not query.strip():
            return []
        scored = []
        for strategy in self.strategies.values():
            haystack = (
                strategy.id, strategy.name, self._service_name(strategy.service_scope), strategy.service_scope,
                strategy.description, " ".join(strategy.steps), strategy.note,
            )
            if fuzzy_match(query, *haystack):
                scored.append((fuzzy_score(query, strategy.id, strategy.name, strategy.description), strategy))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [strategy for _, strategy in scored]

    # ------------------------------------------------------------------
    # Fingerprint hints (knowledge only; no target access)
    # ------------------------------------------------------------------
    def fingerprint(self, text: str) -> list[tuple[str, list[str]]]:
        """Return [(user_line, [service names])] for lines matching probes."""
        matches: list[tuple[str, list[str]]] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            normalized = normalize_skeleton(stripped)
            services: list[str] = []
            for probe_norm, service_id, pattern in self.probe_index:
                if normalized == probe_norm or pattern.match(stripped):
                    service = self.services.get(service_id)
                    name = service.name if service else service_id
                    if name not in services:
                        services.append(name)
            if services:
                matches.append((stripped, services))
        return matches

    # ------------------------------------------------------------------
    # Placeholder metadata
    # ------------------------------------------------------------------
    def placeholder_vocabulary(self) -> tuple[str, ...]:
        names: list[str] = []
        for preset in self.all_chain_presets():
            for name in preset.placeholder_names:
                if name not in names:
                    names.append(name)
            for span in ordered_placeholder_spans(preset.skeleton, preset.placeholder_names):
                if span.name not in names:
                    names.append(span.name)
        return tuple(names)
