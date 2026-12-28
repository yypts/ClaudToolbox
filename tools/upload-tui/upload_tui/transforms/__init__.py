"""Registry of built-in transform modules.

UI code never enumerates techniques itself; it always asks the registry.
"""

from __future__ import annotations

from . import config, content_type, encoding, filename, magic, path, polyglot, race
from .base import ALL_PARSERS, make_transform

MODULES = {
    "extension": filename,
    "content_type": content_type,
    "magic": magic,
    "polyglot": polyglot,
    "config": config,
    "path": path,
    "race": race,
    "encoding": encoding,
}

BUILTIN_TRANSFORMS = [
    transform
    for module in (
        filename,
        content_type,
        magic,
        polyglot,
        config,
        path,
        race,
        encoding,
    )
    for transform in module.TRANSFORMS
]

__all__ = [
    "ALL_PARSERS",
    "BUILTIN_TRANSFORMS",
    "MODULES",
    "make_transform",
]
