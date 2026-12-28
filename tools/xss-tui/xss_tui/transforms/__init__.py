"""Built-in transform plugin collections."""

from __future__ import annotations

from .base import Transform
from .encoding import BUILTIN_ENCODING_TRANSFORMS
from .event import BUILTIN_EVENT_TRANSFORMS
from .mxss import BUILTIN_MXSS_TRANSFORMS
from .protocol import BUILTIN_PROTOCOL_TRANSFORMS
from .tag import BUILTIN_TAG_TRANSFORMS

CATEGORY_LABELS: dict[str, str] = {
    "encoding": "编码与字符",
    "tag": "标签与属性",
    "event": "事件处理器",
    "protocol": "协议与载体",
    "mxss": "mXSS 解析差异",
}

CATEGORY_ORDER: tuple[str, ...] = ("encoding", "tag", "event", "protocol", "mxss")


def builtin_transform_classes() -> list[type[Transform]]:
    return list(
        BUILTIN_ENCODING_TRANSFORMS
        + BUILTIN_TAG_TRANSFORMS
        + BUILTIN_EVENT_TRANSFORMS
        + BUILTIN_PROTOCOL_TRANSFORMS
        + BUILTIN_MXSS_TRANSFORMS
    )


__all__ = [
    "Transform",
    "CATEGORY_LABELS",
    "CATEGORY_ORDER",
    "builtin_transform_classes",
]
