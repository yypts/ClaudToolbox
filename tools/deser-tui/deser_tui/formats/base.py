"""Common interface for all serialization format builders."""

from __future__ import annotations

import abc
from typing import Any

from deser_tui.core.encoding import find_placeholders, hexdump
from deser_tui.core.graph import ObjectGraph


class SerializationError(ValueError):
    """Raised when a graph cannot be turned into a payload."""


class FormatBuilder(abc.ABC):
    format_id: str = ""
    display_name: str = ""
    file_extension: str = ".bin"
    text_output: bool = False

    @abc.abstractmethod
    def validate(self, graph: ObjectGraph) -> list[str]:
        """Return non-blocking warnings. An empty list means no warnings."""

    def errors(self, graph: ObjectGraph) -> list[str]:
        """Return blocking errors. Empty list means generate() can be attempted."""
        return []

    @abc.abstractmethod
    def generate(self, graph: ObjectGraph) -> bytes:
        """Return the serialized payload bytes. Never executes the payload."""

    def preview_text(self, data: bytes) -> str:
        return hexdump(data)

    def text_view(self, data: bytes) -> str:
        """What the output pane's text tab shows."""
        return self.preview_text(data)

    @abc.abstractmethod
    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        """Parse existing payload bytes into an editable graph (no execution)."""

    # Shared helpers -----------------------------------------------------
    @staticmethod
    def placeholder_warnings(graph: ObjectGraph) -> list[str]:
        found: list[str] = []
        for block in graph.blocks:
            for prop in block.properties:
                for text in _string_leaves(prop.value.value, prop.value.value_type()):
                    for mark in find_placeholders(text):
                        if mark not in found:
                            found.append(mark)
            for text in _format_specific_strings(block.format_specific):
                for mark in find_placeholders(text):
                    if mark not in found:
                        found.append(mark)
        if found:
            return ["存在未替换的占位符：" + "、".join(found)]
        return []


def _string_leaves(value: Any, value_type: str) -> list[str]:
    if value_type in ("string", "bytes"):
        if isinstance(value, (bytes, bytearray)):
            return [bytes(value).decode("utf-8", errors="ignore")]
        return [str(value)]
    if value_type == "array" and isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_string_leaves(item, _item_type(item)))
        return out
    if value_type == "map" and isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(_string_leaves(item, _item_type(item)))
        return out
    return []


def _item_type(item: Any) -> str:
    if isinstance(item, str):
        return "string"
    if isinstance(item, (bytes, bytearray)):
        return "bytes"
    if isinstance(item, list):
        return "array"
    if isinstance(item, dict):
        return "map"
    return "scalar"


def _format_specific_strings(spec: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for value in spec.values():
        out.extend(_any_strings(value))
    return out


def _any_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out.extend(_any_strings(item))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_any_strings(item))
        return out
    return []
