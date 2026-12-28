"""Helpers for declaring pure transforms.

Each built-in technique is a distinct :class:`UploadTransform` object.  The
UI reads all metadata and behaviour from the registry; no bypass logic lives
in widget code.
"""

from __future__ import annotations

from typing import Callable

from ..core.model import UploadPayload, UploadTransform

ALL_PARSERS = ["php", "apache", "nginx", "iis", "php_fpm", "generic"]


def make_transform(
    *,
    id: str,
    name: str,
    category: str,
    description: str,
    applicable_when: list[str],
    parser_scope: list[str],
    fn: Callable[[UploadPayload], UploadPayload],
    example: str,
    risk_note: str,
    source: str = "builtin",
) -> UploadTransform:
    return UploadTransform(
        id=id,
        name=name,
        category=category,
        description=description,
        applicable_when=list(applicable_when),
        parser_scope=list(parser_scope),
        transform_fn=fn,
        example=example,
        risk_note=risk_note,
        source=source,
    )
