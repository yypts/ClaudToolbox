"""Shared data models for ssti-tui.

Everything in this module is plain, inert data.  No model can execute,
render or transmit template content.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping


@dataclass(frozen=True)
class FilterPreset:
    """A filter/function syntax preset shown for one template engine."""

    id: str
    name: str
    category: str
    syntax: str
    description: str = ""


@dataclass(frozen=True)
class TemplatePreset:
    """A payload skeleton with placeholders.  Never a complete exploit."""

    id: str
    name: str
    category: str
    engine_scope: tuple[str, ...]
    template: str
    description: str
    injection_use: str
    requires: tuple[str, ...] = ()
    risk_note: str = ""
    context_scope: tuple[str, ...] = ("*",)


@dataclass(frozen=True)
class Assumption:
    """A filter / WAF / context hypothesis used by the recommender."""

    id: str
    name: str
    description: str
    category: str
    recommended: tuple[str, ...] = ()
    recommended_chains: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class ContextMode:
    id: str
    name: str
    description: str
    recommended_transforms: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    wrapping: bool = False


@dataclass(frozen=True)
class StrategyPreset:
    """A one-click recipe.

    ``transform_ids`` are always applied through the deformation pipeline.
    ``chain_ids`` are object-path skeletons, never complete payloads.  The
    optional probe / placeholder fields build a fresh syntax skeleton.
    """

    id: str
    name: str
    description: str
    applies_to: str
    engine_scope: tuple[str, ...] = ("*",)
    context_scope: tuple[str, ...] = ("*",)
    transform_ids: tuple[str, ...] = ()
    chain_ids: tuple[str, ...] = ()
    chain_apply: str = "first"  # first | all | none
    probe_mode: str = ""  # "" | "current" | "all"
    inject_placeholder: str = ""  # e.g. SLEEP, CALLBACK
    context_steps: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObjectChain:
    """A version-sensitive object-path skeleton and its safety metadata."""

    id: str
    engine: str
    name: str
    category: str
    chain_skeleton: str
    entry_object: str
    steps: tuple[str, ...]
    engine_version: str
    prerequisites: tuple[str, ...]
    limitations: str
    placeholder_names: tuple[str, ...]
    risk_note: str
    example_skeleton: str = ""

    def risk_tags(self) -> tuple[str, ...]:
        tags: list[str] = []
        if self.prerequisites:
            tags.append("前置条件敏感")
        if self.category in {"rce", "file_read"}:
            tags.append("高影响骨架")
        elif self.category == "sandbox_bypass":
            tags.append("沙箱/版本敏感")
        else:
            tags.append("版本敏感")
        return tuple(tags)


@dataclass(frozen=True)
class Recommendation:
    kind: str  # transform | chain
    id: str
    name: str
    reason: str
    score: int
    note: str = ""
    applied: bool = False

    @property
    def action_label(self) -> str:
        if self.kind == "chain":
            return "插入骨架"
        if self.applied:
            return "已应用"
        return "一键应用"


@dataclass(frozen=True)
class PipelineStep:
    index: int
    transform_id: str
    name: str
    before: str
    after: str
    changed: bool
    note: str = ""


@dataclass(frozen=True)
class PipelineResult:
    input_text: str
    final_text: str
    steps: tuple[PipelineStep, ...]
    warnings: tuple[str, ...] = ()

    @property
    def changed(self) -> bool:
        return self.final_text != self.input_text


@dataclass(frozen=True)
class ContextResult:
    context: ContextMode
    final_text: str
    notes: tuple[str, ...]
    parameter_shapes: tuple[tuple[str, str], ...] = ()
    wrapped: bool = False


@dataclass(frozen=True)
class TemplateCandidate:
    """One autocomplete candidate."""

    label: str
    insert: str
    kind: str
    detail: str
    replace_trigger: bool = True
