"""Echo-way preset plugins."""
from __future__ import annotations

from ..models import EchoPreset
from . import blind, direct, file, out_of_band, redis_echo


def all_echoes() -> list[EchoPreset]:
    result: list[EchoPreset] = []
    for module in (direct, file, out_of_band, blind, redis_echo):
        result.extend(module.get_echoes())
    return result


ECHOES = all_echoes()
__all__ = ["all_echoes", "ECHOES"]
