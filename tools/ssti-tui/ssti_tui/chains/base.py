"""Helpers for declarative object-chain plugins."""

from __future__ import annotations

from ..models import ObjectChain


def chain(
    *,
    id: str,
    engine: str,
    name: str,
    category: str,
    chain_skeleton: str,
    entry_object: str,
    steps: tuple[str, ...],
    engine_version: str,
    prerequisites: tuple[str, ...],
    limitations: str,
    placeholder_names: tuple[str, ...],
    risk_note: str,
    example_skeleton: str = "",
) -> ObjectChain:
    return ObjectChain(
        id=id,
        engine=engine,
        name=name,
        category=category,
        chain_skeleton=chain_skeleton,
        entry_object=entry_object,
        steps=steps,
        engine_version=engine_version,
        prerequisites=prerequisites,
        limitations=limitations,
        placeholder_names=placeholder_names,
        risk_note=risk_note,
        example_skeleton=example_skeleton or chain_skeleton,
    )


__all__ = ["chain"]
