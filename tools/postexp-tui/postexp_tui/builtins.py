"""Assemble the built-in registry from service, vector and preset plugins."""
from __future__ import annotations

from . import services, vectors
from .assumptions import builtin_assumptions
from .echoes import all_echoes
from .poststage import all_poststage
from .registry import Registry
from .strategies import builtin_strategies
from .templates import builtin_templates


def build_builtin_registry() -> Registry:
    registry = Registry()
    for service in services.ALL_SERVICES:
        registry.register_service(service)
    for vector in vectors.all_vectors():
        registry.add_vector(vector)
    for preset in all_echoes():
        registry.add_echo(preset)
    for preset in all_poststage():
        registry.add_poststage(preset)
    for preset in builtin_templates():
        registry.add_template(preset)
    for preset in builtin_strategies():
        registry.add_strategy(preset)
    for assumption in builtin_assumptions():
        registry.add_assumption(assumption)
    registry.rebuild_indexes()
    return registry


__all__ = ["build_builtin_registry"]
