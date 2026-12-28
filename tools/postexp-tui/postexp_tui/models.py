"""Data models and the service plugin interface.

Everything the UI shows is generated from these objects.  No model holds a
real target, credential, callback address or executable exploit payload.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from typing import Any


# ---------------------------------------------------------------------------
# Preset models
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PresetBase:
    """Common metadata shared by vectors, echoes, post-stage presets and templates."""

    id: str
    name: str
    category: str
    stage: str
    skeleton: str
    description: str
    service_scope: str = "generic"
    injection_use: str = ""
    prerequisites: tuple[str, ...] = ()
    version_notes: str = ""
    risk_note: str = ""
    placeholder_names: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    applicable_when: tuple[str, ...] = ()
    requires_egress: bool = False
    requires_dns: bool = False
    requires_callback: bool = False
    note_only: bool = False
    priority: float = 0.0
    tags: tuple[str, ...] = ()
    kind: str = "preset"

    def with_updates(self, **changes: Any) -> "PresetBase":
        return replace(self, **changes)


@dataclass(frozen=True)
class VectorPreset(PresetBase):
    """One command/information skeleton vector (a single data object)."""

    kind: str = "vector"


@dataclass(frozen=True)
class TemplatePreset(PresetBase):
    """A one-click editable skeleton template (inserted at the cursor)."""

    kind: str = "template"


@dataclass(frozen=True)
class EchoPreset(PresetBase, ABC):
    """Abstract base for echo-way presets."""

    mode: str = "direct"
    include_in_layer: bool = True
    kind: str = "echo"

    @abstractmethod
    def render(self) -> str:
        """Return the skeleton text contributed by this echo preset."""


@dataclass(frozen=True)
class EchoSkeleton(EchoPreset):
    """Concrete echo preset; the skeleton is a pure string template."""

    def render(self) -> str:
        return self.skeleton


@dataclass(frozen=True)
class PostStagePreset(PresetBase, ABC):
    """Abstract base for post-execution stage presets."""

    kind: str = "poststage"

    @abstractmethod
    def render(self) -> str:
        """Return the skeleton text, or an empty string for knowledge hints."""


@dataclass(frozen=True)
class PostStageSkeleton(PostStagePreset):
    def render(self) -> str:
        return self.skeleton


@dataclass(frozen=True)
class FilterAssumption:
    """A hypothetical input filter / target hardening condition.

    These are *assumptions*, not observations about a target.  They only alter
    which skeleton is recommended and which applied skeleton needs a warning.
    """

    id: str
    name: str
    category: str
    description: str
    tokens: tuple[str, ...] = ()
    regex: str = ""
    flag: str = ""
    min_length: int = 0
    scope: str = ""
    strip_placeholders: bool = False
    caveat_only: bool = False
    conflict_note: str = ""


@dataclass(frozen=True)
class StrategyPreset:
    """An ordered chain of preset ids.  Applying it only fills in skeletons."""

    id: str
    name: str
    description: str
    service_scope: str
    steps: tuple[str, ...]
    stage: str = ""
    echo_mode: str = ""
    note: str = ""


@dataclass(frozen=True)
class VersionNote:
    """One row of the version/dependency quick reference."""

    service_scope: str
    feature: str
    version_range: str
    prerequisites: tuple[str, ...] = ()
    risk_note: str = ""


@dataclass(frozen=True)
class CompatHint:
    """Cross-service incompatibility hint and a syntax-only replacement."""

    pattern: str
    label: str
    replacement: str
    note: str = ""


# ---------------------------------------------------------------------------
# Service plugin interface
# ---------------------------------------------------------------------------
class ServiceProfile(ABC):
    """Unified interface every middleware service plugin implements."""

    id: str
    name: str
    default_port: int
    auth_modes: list[str]
    summary: str = ""

    @abstractmethod
    def probe_skeletons(self) -> list[str]:
        """Read-only probe skeletons."""

    @abstractmethod
    def command_exec_vectors(self) -> list[str]:
        """Vector ids that represent command/API execution or write primitives."""

    @abstractmethod
    def write_file_vectors(self) -> list[str]:
        """Vector ids that write files or data which may become files."""

    @abstractmethod
    def persistence_vectors(self) -> list[str]:
        """Vector ids related to persistence."""

    @abstractmethod
    def version_notes(self) -> str:
        """Human-readable version dependencies."""

    @abstractmethod
    def prerequisites(self) -> list[str]:
        """Preconditions to check before using any vector."""

    @abstractmethod
    def limitations(self) -> str:
        """Honest limits, non-goals and context restrictions."""

    @abstractmethod
    def sandbox_notes(self) -> str:
        """Sandbox / permissions / configuration notes."""

    @abstractmethod
    def keyword_blacklist(self) -> list[str]:
        """Common keyword-filter candidates (knowledge hint only)."""

    def version_matrix(self) -> list[VersionNote]:
        """Rows for the version/dependency quick reference table."""
        return []

    def syntax_hints(self) -> list[CompatHint]:
        """Foreign syntax patterns and current-service equivalents."""
        return []

    def display_port(self) -> str:
        return str(self.default_port) if self.default_port else "任意/按协议"

    def auth_text(self) -> str:
        return "、".join(self.auth_modes)


# ---------------------------------------------------------------------------
# Runtime state models (UI / pipeline)
# ---------------------------------------------------------------------------
@dataclass
class ChainStep:
    """A skeleton inserted by the user into the working buffer."""

    uid: int
    item_id: str
    kind: str
    name: str
    category: str
    stage: str
    service_scope: str
    skeleton: str
    placeholder_names: tuple[str, ...] = ()
    inserted_text: str = ""
    inserted_offset: int = 0
    separator_before: str = ""
    snapshot: str = ""
    conflicts: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class CompletionCandidate:
    """One entry in the local completion popup."""

    label: str
    insert_text: str
    kind: str
    placeholder_names: tuple[str, ...] = ()
    detail: str = ""
    source_id: str = ""


@dataclass(frozen=True)
class StepTrace:
    """Pipeline trace entry: the intermediate output after one step."""

    step_id: str
    name: str
    skeleton: str
    snapshot: str


@dataclass(frozen=True)
class PipelineResult:
    """Pure-string result of composing a base skeleton with ordered steps."""

    base_text: str
    output: str
    echo_block: str
    preview: str
    traces: tuple[StepTrace, ...]


__all__ = [
    "PresetBase",
    "VectorPreset",
    "TemplatePreset",
    "EchoPreset",
    "EchoSkeleton",
    "PostStagePreset",
    "PostStageSkeleton",
    "FilterAssumption",
    "StrategyPreset",
    "VersionNote",
    "CompatHint",
    "ServiceProfile",
    "ChainStep",
    "CompletionCandidate",
    "StepTrace",
    "PipelineResult",
]
