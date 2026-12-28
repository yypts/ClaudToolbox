"""Built-in transform registry and loading helpers."""

from __future__ import annotations

from .base import Transform, make_transform_class, tech
from .custom import make_custom_transform
from .encoding import CATEGORY as CATEGORY_A, TRANSFORMS as _A
from .split import CATEGORY as CATEGORY_B, TRANSFORMS as _B
from .attrs import CATEGORY as CATEGORY_C, TRANSFORMS as _C
from .control import CATEGORY as CATEGORY_D, TRANSFORMS as _D
from .context import CATEGORY as CATEGORY_E, TRANSFORMS as _E

CATEGORY_ORDER: tuple[str, ...] = (
    CATEGORY_A,
    CATEGORY_B,
    CATEGORY_C,
    CATEGORY_D,
    CATEGORY_E,
    "F · 自定义",
)

BUILTIN_TRANSFORMS: tuple[Transform, ...] = tuple(_A + _B + _C + _D + _E)

__all__ = [
    "BUILTIN_TRANSFORMS",
    "CATEGORY_ORDER",
    "Transform",
    "make_custom_transform",
    "make_transform_class",
    "tech",
]
