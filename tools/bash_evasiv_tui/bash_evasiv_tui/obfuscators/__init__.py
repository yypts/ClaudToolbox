"""Built-in obfuscator plugin modules, ordered by the A-J category table."""

from __future__ import annotations

import inspect

from . import (
    backslash_lines,
    encoding,
    execution,
    php_increment,
    quoting,
    separators,
    transforms,
    variables,
    whitespace,
    wildcards,
)
from .base import ObfuscationError, Obfuscator

MODULES = (
    encoding,
    quoting,
    wildcards,
    whitespace,
    variables,
    backslash_lines,
    transforms,
    execution,
    separators,
    php_increment,
)


def builtin_obfuscators() -> list[Obfuscator]:
    instances: list[Obfuscator] = []
    for module in MODULES:
        for value in vars(module).values():
            if (
                inspect.isclass(value)
                and issubclass(value, Obfuscator)
                and value is not Obfuscator
                and value.__module__ == module.__name__
                and not inspect.isabstract(value)
            ):
                instances.append(value())
    return instances


__all__ = ["Obfuscator", "ObfuscationError", "builtin_obfuscators", "MODULES"]
