"""Small constructors that keep the preset data modules readable.

Every constructor returns the concrete model object; no logic beyond normalising
lists to tuples and deriving placeholder names/categories lives here.
"""
from __future__ import annotations

from typing import Any, Iterable

from .constants import STAGE_CATEGORIES
from .models import (
    EchoSkeleton,
    PostStageSkeleton,
    TemplatePreset,
    VectorPreset,
)
from .placeholders import find_placeholder_names


def as_tuple(value: Any) -> tuple:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _placeholders(skeleton: str, names: Iterable[str] | None) -> tuple[str, ...]:
    if names is None:
        return tuple(find_placeholder_names(skeleton))
    return as_tuple(names)


def _common(
    *,
    skeleton: str,
    placeholder_names: Iterable[str] | None,
    prerequisites: Iterable[str],
    conflicts: Iterable[str],
    applicable_when: Iterable[str],
    tags: Iterable[str],
    note_only: bool | None,
) -> dict[str, Any]:
    return {
        "skeleton": skeleton,
        "placeholder_names": _placeholders(skeleton, placeholder_names),
        "prerequisites": as_tuple(prerequisites),
        "conflicts": as_tuple(conflicts),
        "applicable_when": as_tuple(applicable_when),
        "tags": as_tuple(tags),
        "note_only": (not bool(skeleton.strip())) if note_only is None else bool(note_only),
    }


def vector(
    id: str,
    name: str,
    stage: str,
    skeleton: str,
    *,
    service: str = "generic",
    category: str | None = None,
    description: str = "",
    injection_use: str = "",
    prerequisites: Iterable[str] = (),
    version_notes: str = "",
    risk_note: str = "",
    placeholder_names: Iterable[str] | None = None,
    conflicts: Iterable[str] = (),
    applicable_when: Iterable[str] = (),
    requires_egress: bool = False,
    requires_dns: bool = False,
    requires_callback: bool = False,
    priority: float = 0.0,
    tags: Iterable[str] = (),
    note_only: bool | None = None,
) -> VectorPreset:
    common = _common(
        skeleton=skeleton,
        placeholder_names=placeholder_names,
        prerequisites=prerequisites,
        conflicts=conflicts,
        applicable_when=applicable_when,
        tags=tags,
        note_only=note_only,
    )
    return VectorPreset(
        id=id,
        name=name,
        category=category or STAGE_CATEGORIES.get(stage, stage),
        stage=stage,
        description=description,
        service_scope=service,
        injection_use=injection_use,
        version_notes=version_notes,
        risk_note=risk_note,
        requires_egress=requires_egress,
        requires_dns=requires_dns,
        requires_callback=requires_callback,
        priority=priority,
        **common,
    )


def template(
    id: str,
    name: str,
    stage: str,
    skeleton: str,
    *,
    service: str = "generic",
    category: str | None = None,
    description: str = "",
    injection_use: str = "",
    prerequisites: Iterable[str] = (),
    version_notes: str = "",
    risk_note: str = "",
    placeholder_names: Iterable[str] | None = None,
    tags: Iterable[str] = (),
    priority: float = 0.0,
) -> TemplatePreset:
    common = _common(
        skeleton=skeleton,
        placeholder_names=placeholder_names,
        prerequisites=prerequisites,
        conflicts=(),
        applicable_when=(),
        tags=tags,
        note_only=False,
    )
    return TemplatePreset(
        id=id,
        name=name,
        category=category or STAGE_CATEGORIES.get(stage, stage),
        stage=stage,
        description=description,
        service_scope=service,
        injection_use=injection_use,
        version_notes=version_notes,
        risk_note=risk_note,
        priority=priority,
        **common,
    )


def echo(
    id: str,
    name: str,
    mode: str,
    skeleton: str,
    *,
    stage: str = "echo",
    category: str = "回显骨架",
    description: str = "",
    injection_use: str = "",
    prerequisites: Iterable[str] = (),
    version_notes: str = "",
    risk_note: str = "",
    placeholder_names: Iterable[str] | None = None,
    conflicts: Iterable[str] = (),
    applicable_when: Iterable[str] = (),
    requires_egress: bool = False,
    requires_dns: bool = False,
    requires_callback: bool = False,
    include_in_layer: bool = True,
    tags: Iterable[str] = (),
    note_only: bool | None = None,
    priority: float = 0.0,
) -> EchoSkeleton:
    common = _common(
        skeleton=skeleton,
        placeholder_names=placeholder_names,
        prerequisites=prerequisites,
        conflicts=conflicts,
        applicable_when=applicable_when,
        tags=tags,
        note_only=note_only,
    )
    return EchoSkeleton(
        id=id,
        name=name,
        category=category,
        stage=stage,
        description=description,
        service_scope="generic",
        injection_use=injection_use,
        version_notes=version_notes,
        risk_note=risk_note,
        mode=mode,
        include_in_layer=include_in_layer,
        requires_egress=requires_egress,
        requires_dns=requires_dns,
        requires_callback=requires_callback,
        priority=priority,
        **common,
    )


def poststage(
    id: str,
    name: str,
    stage: str,
    skeleton: str,
    *,
    category: str | None = None,
    description: str = "",
    injection_use: str = "",
    prerequisites: Iterable[str] = (),
    version_notes: str = "",
    risk_note: str = "",
    placeholder_names: Iterable[str] | None = None,
    conflicts: Iterable[str] = (),
    applicable_when: Iterable[str] = (),
    tags: Iterable[str] = (),
    note_only: bool | None = None,
    priority: float = 0.0,
) -> PostStageSkeleton:
    common = _common(
        skeleton=skeleton,
        placeholder_names=placeholder_names,
        prerequisites=prerequisites,
        conflicts=conflicts,
        applicable_when=applicable_when,
        tags=tags,
        note_only=note_only,
    )
    return PostStageSkeleton(
        id=id,
        name=name,
        category=category or STAGE_CATEGORIES.get(stage, stage),
        stage=stage,
        description=description,
        service_scope="generic",
        injection_use=injection_use,
        version_notes=version_notes,
        risk_note=risk_note,
        priority=priority,
        **common,
    )
