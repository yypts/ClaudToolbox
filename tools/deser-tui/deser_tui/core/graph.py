"""Object graph model shared by every format builder and the TUI."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any, Iterator

VALUE_TYPES = (
    "string",
    "int",
    "float",
    "bool",
    "null",
    "bytes",
    "array",
    "map",
    "object_ref",
)

FORMATS: dict[str, str] = {
    "php": "PHP",
    "java": "Java",
    "pickle": "Python pickle",
    "ruby": "Ruby Marshal",
    "dotnet": ".NET BinaryFormatter",
    "yaml": "YAML",
}

FORMAT_ORDER = tuple(FORMATS)


@dataclass
class ValueNode:
    kind: str  # literal / object_ref / array / map / bytes / null
    value: Any = None
    type_tag: str = "string"
    php_visibility: str = "public"
    owner_class: str = ""
    php_ref_type: str = "R"
    java_type: str = "L"
    java_signature: str = ""

    def value_type(self) -> str:
        """Normalised UI-level value type (string/int/.../object_ref)."""
        if self.kind == "literal":
            tag = (self.type_tag or "").lower()
            if tag in ("string", "int", "float", "bool", "bytes", "null"):
                return tag
            return "string"
        if self.kind == "null":
            return "null"
        if self.kind in ("object_ref", "array", "map", "bytes"):
            return self.kind
        return "string"

    def literal_kind(self) -> str:
        vt = self.value_type()
        return "literal" if vt in ("string", "int", "float", "bool") else vt

    def summary(self, limit: int = 28) -> str:
        vt = self.value_type()
        if vt == "object_ref":
            return f"→ {self.value or '?'}"
        if vt == "array":
            return f"[{len(self.value)} 项]" if isinstance(self.value, list) else "[?]"
        if vt == "map":
            return f"{{{len(self.value)} 项}}" if isinstance(self.value, dict) else "{?}"
        if vt == "null":
            return "null"
        if vt == "bytes":
            raw = self.value if isinstance(self.value, (bytes, bytearray)) else str(self.value).encode("utf-8")
            return f"{len(raw)}B " + raw[:12].hex()
        if vt == "bool":
            return "true" if self.value else "false"
        if vt == "string":
            text = str(self.value).replace("\x00", "\\0").replace("\n", "\\n").replace("\r", "\\r")
            if len(text) > limit:
                text = text[: limit - 1] + "…"
            return f'"{text}"'
        return str(self.value)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "kind": self.kind,
            "value": self.value,
            "type_tag": self.type_tag,
        }
        if self.php_visibility != "public":
            data["php_visibility"] = self.php_visibility
        if self.owner_class:
            data["owner_class"] = self.owner_class
        if self.php_ref_type != "R":
            data["php_ref_type"] = self.php_ref_type
        if self.kind in ("object_ref", "array", "map", "bytes", "literal", "null"):
            if self.java_type != "L":
                data["java_type"] = self.java_type
            if self.java_signature:
                data["java_signature"] = self.java_signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ValueNode":
        kwargs = {k: data[k] for k in cls.__dataclass_fields__ if k in data}  # type: ignore[attr-defined]
        return cls(**kwargs)


@dataclass
class Property:
    name: str
    value: ValueNode

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value.to_dict()}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Property":
        raw = data.get("value", {})
        return cls(name=str(data.get("name", "")), value=ValueNode.from_dict(raw))


@dataclass
class ObjectBlock:
    id: str
    class_name: str
    properties: list[Property] = field(default_factory=list)
    format_specific: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def get_property(self, name: str) -> Property | None:
        for prop in self.properties:
            if prop.name == name:
                return prop
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "class_name": self.class_name,
            "properties": [p.to_dict() for p in self.properties],
            "format_specific": copy.deepcopy(self.format_specific),
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ObjectBlock":
        return cls(
            id=str(data.get("id", "")),
            class_name=str(data.get("class_name", data.get("class", ""))),
            properties=[Property.from_dict(p) for p in data.get("properties", [])],
            format_specific=dict(data.get("format_specific") or {}),
            notes=str(data.get("notes", "")),
        )


@dataclass
class ObjectGraph:
    blocks: list[ObjectBlock] = field(default_factory=list)
    root_id: str = ""
    format: str = "php"
    format_version: str = ""
    format_specific: dict[str, Any] = field(default_factory=dict)

    def block(self, block_id: str) -> ObjectBlock | None:
        for block in self.blocks:
            if block.id == block_id:
                return block
        return None

    def block_ids(self) -> list[str]:
        return [b.id for b in self.blocks]

    def next_block_id(self, prefix: str = "obj") -> str:
        used = set(self.block_ids())
        n = 1
        while f"{prefix}{n}" in used:
            n += 1
        return f"{prefix}{n}"

    def next_property_name(self, block: ObjectBlock) -> str:
        used = {p.name for p in block.properties}
        n = 1
        while f"prop{n}" in used:
            n += 1
        return f"prop{n}"

    def iter_values(self) -> Iterator[ValueNode]:
        for block in self.blocks:
            for prop in block.properties:
                yield prop.value
                yield from _walk_nested(prop.value)

    def iter_referenced_ids(self) -> Iterator[str]:
        for node in self.iter_values():
            if node.value_type() == "object_ref" and isinstance(node.value, str):
                yield node.value
            for item in _walk_nested(node):
                if item.value_type() == "object_ref" and isinstance(item.value, str):
                    yield item.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "format_version": self.format_version,
            "root_id": self.root_id,
            "format_specific": copy.deepcopy(self.format_specific),
            "blocks": [b.to_dict() for b in self.blocks],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ObjectGraph":
        return cls(
            blocks=[ObjectBlock.from_dict(b) for b in data.get("blocks", [])],
            root_id=str(data.get("root_id", "")),
            format=str(data.get("format", "php")),
            format_version=str(data.get("format_version", "")),
            format_specific=dict(data.get("format_specific") or {}),
        )

    def clone(self) -> "ObjectGraph":
        return copy.deepcopy(self)


def _walk_nested(node: ValueNode) -> Iterator[ValueNode]:
    """Yield pseudo nodes for ``{'__ref__': id}`` markers nested in arrays/maps."""
    vt = node.value_type()
    if vt == "array" and isinstance(node.value, list):
        for item in node.value:
            yield from _walk_item(item)
    elif vt == "map" and isinstance(node.value, dict):
        for item in node.value.values():
            yield from _walk_item(item)


def _walk_item(item: Any) -> Iterator[ValueNode]:
    if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
        yield ValueNode(kind="object_ref", value=str(item["__ref__"]), type_tag="object_ref")
    elif isinstance(item, list):
        for sub in item:
            yield from _walk_item(sub)
    elif isinstance(item, dict):
        for sub in item.values():
            yield from _walk_item(sub)


def default_format_specific(fmt: str) -> dict[str, Any]:
    if fmt == "java":
        return {"serialVersionUID": "", "super_class": ""}
    if fmt == "pickle":
        return {
            "mode": "reduce",
            "protocol": 0,
            "callable_module": "posix",
            "callable_name": "system",
            "args": ["{CMD}"],
            "state": None,
            "opcode_source": "GLOBAL 'posix\\nsystem\\n'\nMARK\nSTRING 'id'\nTUPLE\nREDUCE\nSTOP",
        }
    if fmt == "dotnet":
        return {"mode": "skeleton", "base_payload_base64": "", "replacements": {}}
    if fmt == "yaml":
        return {"module": "", "yaml_kind": "object", "args": []}
    return {}


def default_property_value(fmt: str, graph: ObjectGraph | None = None, block: ObjectBlock | None = None) -> ValueNode:
    """A neutral, placeholder-only default for newly added properties."""
    if fmt == "java":
        return ValueNode(
            kind="literal",
            value="",
            type_tag="string",
            java_type="L",
            java_signature="Ljava/lang/String;",
        )
    return ValueNode(kind="literal", value="", type_tag="string")


def default_graph(fmt: str) -> ObjectGraph:
    version = "5" if fmt == "java" else ("4.8" if fmt == "ruby" else "")
    return ObjectGraph(blocks=[], root_id="", format=fmt, format_version=version)


def graph_to_json(graph: ObjectGraph) -> str:
    return json.dumps(graph.to_dict(), ensure_ascii=False, indent=2)
