"""Post-stage preset plugins."""
from __future__ import annotations

from ..models import PostStagePreset
from . import lateral, persistence, privesc


def all_poststage() -> list[PostStagePreset]:
    result: list[PostStagePreset] = []
    for module in (persistence, privesc, lateral):
        result.extend(module.get_poststage())
    return result


POSTSTAGE = all_poststage()
__all__ = ["all_poststage", "POSTSTAGE"]
