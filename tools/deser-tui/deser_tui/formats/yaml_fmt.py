"""YAML payload builder for PyYAML's Python object tags.

Generation writes text only.  Validation uses yaml.compose, which builds a node
graph without constructing any Python objects.  No YAML loader is invoked.
"""

from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass
from typing import Any

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from deser_tui.core.graph import ObjectBlock, ObjectGraph, Property, ValueNode
from deser_tui.core.validator import reachable_ids, structural_errors
from deser_tui.formats.base import FormatBuilder, SerializationError

DOTTED_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
ANCHOR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
YAML_KINDS = ("object", "apply", "new", "name")
TAG_PREFIX = "tag:yaml.org,2002:python/"


@dataclass(frozen=True)
class _BlockRef:
    block_id: str


@dataclass(frozen=True)
class _Alias:
    block_id: str


class _YamlWriter:
    def __init__(self, graph: ObjectGraph) -> None:
        self.graph = graph
        self.blocks = {b.id: b for b in graph.blocks}
        self.emitted: set[str] = set()

    def render(self) -> str:
        out = self._render_block(self.graph.root_id, 0, "")
        return out.rstrip("\n") + "\n"

    # Value conversion ---------------------------------------------------
    def _convert_vnode(self, node: ValueNode) -> Any:
        vt = node.value_type()
        if vt == "object_ref":
            return _BlockRef(str(node.value))
        if vt == "bytes":
            return bytes(node.value) if isinstance(node.value, (bytes, bytearray)) else str(node.value).encode("utf-8")
        if vt in ("string", "int", "float", "bool", "null"):
            return node.value
        return _convert_raw(node.value)

    def _render_block(self, block_id: str, indent: int, lead: str) -> str:
        if block_id in self.emitted:
            return self._render_raw(_Alias(block_id), indent, lead)
        block = self.blocks.get(block_id)
        if block is None:
            raise SerializationError(f"引用了不存在的 YAML 块：{block_id!r}")
        self.emitted.add(block_id)
        spec = block.format_specific or {}
        kind = spec.get("yaml_kind", "object")
        module = str(spec.get("module", "")).strip()
        target = f"{module}.{block.class_name.strip()}"
        header = f"&{block_id} !!{_tag_for(kind)}:{target}"
        if kind == "name":
            return " " * indent + lead + header + " ''\n"
        if kind == "apply":
            args = spec["args"] if "args" in spec else [self._convert_vnode(p.value) for p in block.properties]
            data: Any = _convert_raw(args)
        else:
            data = {prop.name: self._convert_vnode(prop.value) for prop in block.properties}
        return self._render_raw(data, indent, lead + header)

    # Generic block renderer --------------------------------------------
    def _render_raw(self, value: Any, indent: int, lead: str = "") -> str:
        pad = " " * indent
        if isinstance(value, _Alias):
            return pad + lead + "*" + value.block_id + "\n"
        if isinstance(value, _BlockRef):
            return self._render_block(value.block_id, indent, lead)
        if isinstance(value, dict):
            if not value:
                return pad + lead + "{}\n"
            out = ""
            child = indent
            if lead:
                out += pad + lead.rstrip() + "\n"
                child = indent + 2
            for key, item in value.items():
                key_text = json.dumps(str(key), ensure_ascii=False)
                out += self._render_raw(item, child, key_text + ": ")
            return out
        if isinstance(value, (list, tuple)):
            if not value:
                return pad + lead + "[]\n"
            out = ""
            child = indent
            if lead:
                out += pad + lead.rstrip() + "\n"
                child = indent + 2
            for item in value:
                out += self._render_raw(item, child, "- ")
            return out
        return pad + lead + _scalar_text(value) + "\n"


def _tag_for(kind: str) -> str:
    # Real PyYAML tags: python/object, python/object/new, python/object/apply, python/name.
    if kind == "object":
        return "python/object"
    if kind == "apply":
        return "python/object/apply"
    if kind == "new":
        return "python/object/new"
    return "python/name"


def _convert_raw(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value.keys()) == {"__ref__"}:
            return _BlockRef(str(value["__ref__"]))
        return {str(k): _convert_raw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_convert_raw(v) for v in value]
    if isinstance(value, bytearray):
        return bytes(value)
    return value


def _scalar_text(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return ".nan"
        if math.isinf(value):
            return ".inf" if value > 0 else "-.inf"
        return repr(value)
    if isinstance(value, (bytes, bytearray)):
        return '!!binary "' + base64.b64encode(bytes(value)).decode("ascii") + '"'
    return json.dumps(str(value), ensure_ascii=False)


class YamlBuilder(FormatBuilder):
    format_id = "yaml"
    display_name = "PyYAML object tags"
    file_extension = ".yaml"
    text_output = True

    def __init__(self) -> None:
        self.last_error = ""

    def _spec(self, block: ObjectBlock) -> tuple[str, str]:
        spec = block.format_specific or {}
        return str(spec.get("yaml_kind", "object")), str(spec.get("module", "")).strip()

    def errors(self, graph: ObjectGraph) -> list[str]:
        errs: list[str] = []
        for block in graph.blocks:
            kind, module = self._spec(block)
            if kind not in YAML_KINDS:
                errs.append(f"块 {block.id} 的 yaml_kind 无效：{kind!r}（可选 object/apply/new/name）。")
            if not module or not DOTTED_RE.match(module):
                errs.append(f"块 {block.id} 需要有效的 module（例如 os、builtins）；当前为 {module!r}。")
            if not block.class_name.strip() or not DOTTED_RE.match(block.class_name.strip()):
                errs.append(f"块 {block.id} 的 class_name 不是有效的 Python 名称：{block.class_name!r}。")
            if not ANCHOR_RE.match(block.id):
                errs.append(f"块 id {block.id!r} 不能作为 YAML 锚点（仅允许字母、数字、下划线、连字符，且不以数字开头）。")
            spec = block.format_specific or {}
            if kind == "apply":
                if "args" in spec and not isinstance(spec.get("args"), list):
                    errs.append(f"块 {block.id} 的 apply 参数 args 必须是 JSON 数组。")
                for arg in spec.get("args", []):
                    for ref in _raw_refs(arg):
                        if graph.block(ref) is None:
                            errs.append(f"块 {block.id} 的 apply 参数引用了不存在的块 {ref!r}。")
            for prop in block.properties:
                if prop.value.value_type() == "object_ref" and graph.block(str(prop.value.value)) is None:
                    errs.append(f"块 {block.id} 属性 {prop.name} 引用了不存在的块 {prop.value.value!r}。")
                for ref in _nested_refs(prop.value.value, prop.value.value_type()):
                    if graph.block(ref) is None:
                        errs.append(f"块 {block.id} 属性 {prop.name} 内嵌引用了不存在的块 {ref!r}。")
        return _dedupe(errs)

    def validate(self, graph: ObjectGraph) -> list[str]:
        warnings: list[str] = []
        for block in graph.blocks:
            kind, _ = self._spec(block)
            if kind in ("apply", "name") and block.properties:
                warnings.append(f"块 {block.id} 的类型为 {kind}，其属性列表不会输出到 YAML。")
        warnings.extend(self.placeholder_warnings(graph))
        if graph.blocks:
            for block in graph.blocks:
                if block.id not in reachable_ids(graph):
                    warnings.append(f"块 {block.id} 未被根对象引用，不会出现在 YAML 中。")
        return _dedupe(warnings)

    def generate(self, graph: ObjectGraph) -> bytes:
        errs = structural_errors(graph) + self.errors(graph)
        if errs:
            raise SerializationError("；".join(errs))
        text = _YamlWriter(graph).render()
        try:
            yaml.compose(text)  # compose only: no Python objects are constructed
        except yaml.YAMLError as exc:
            raise SerializationError(f"生成的 YAML 语法无效：{exc}") from exc
        return text.encode("utf-8")

    def preview_text(self, data: bytes) -> str:
        return data.decode("utf-8", errors="replace")

    def text_view(self, data: bytes) -> str:
        return self.preview_text(data)

    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        self.last_error = ""
        try:
            text = data.decode("utf-8")
            root = yaml.compose(text)
            if root is None:
                raise ValueError("空 YAML 文档")
            if not str(getattr(root, "tag", "")).startswith(TAG_PREFIX):
                raise ValueError("根节点不是 PyYAML 的 !!python/... 标签")
            parser = _YamlImportParser()
            graph = parser.parse(root)
            return graph
        except Exception as exc:
            self.last_error = f"YAML 反向解析失败：{exc}"
            return None


# ---------------------------------------------------------------------------
# yaml.compose() node graph -> ObjectGraph (no construction)
# ---------------------------------------------------------------------------

class _YamlImportParser:
    def __init__(self) -> None:
        self.blocks: list[ObjectBlock] = []
        self.memo: dict[int, str] = {}
        self.counter = 0

    def _new_id(self) -> str:
        self.counter += 1
        return f"obj{self.counter}"

    def _tag_kind(self, node: Any) -> tuple[str, str, str]:
        tag = str(getattr(node, "tag", ""))
        if not tag.startswith(TAG_PREFIX):
            raise ValueError(f"不支持的标签：{tag}")
        rest = tag[len(TAG_PREFIX):]
        # Accept both canonical PyYAML tags and the shortened forms some docs use.
        if rest.startswith("object/apply:"):
            kind, target = "apply", rest[len("object/apply:"):]
        elif rest.startswith("object/new:"):
            kind, target = "new", rest[len("object/new:"):]
        elif rest.startswith("object:"):
            kind, target = "object", rest[len("object:"):]
        elif rest.startswith("name:"):
            kind, target = "name", rest[len("name:"):]
        elif rest.startswith("apply:"):
            kind, target = "apply", rest[len("apply:"):]
        elif rest.startswith("new:"):
            kind, target = "new", rest[len("new:"):]
        else:
            raise ValueError(f"无法识别的 Python 标签：{tag}")
        if "." in target:
            module, name = target.rsplit(".", 1)
        else:
            module, name = "", target
        return kind, module, name

    def parse(self, root: Any) -> ObjectGraph:
        if not isinstance(root, (MappingNode, SequenceNode, ScalarNode)):
            raise ValueError("未知 YAML 节点")
        kind, module, name = self._tag_kind(root)
        root_id = self._build_block(root, kind, module, name)
        return ObjectGraph(blocks=self.blocks, root_id=root_id, format="yaml", format_version="")

    def _build_block(self, node: Any, kind: str, module: str, name: str, block_id: str | None = None) -> str:
        existing = self.memo.get(id(node))
        if existing is not None:
            return existing
        block_id = block_id or self._new_id()
        self.memo[id(node)] = block_id
        spec: dict[str, Any] = {"module": module, "yaml_kind": kind}
        properties: list[Property] = []
        if kind == "apply":
            if not isinstance(node, SequenceNode):
                raise ValueError("!!python/object/apply 标签需要序列参数")
            spec["args"] = [self._raw(node_item) for node_item in node.value]
            block = ObjectBlock(id=block_id, class_name=name, properties=[], format_specific=spec)
            self.blocks.append(block)
            return block_id
        if kind == "name":
            block = ObjectBlock(id=block_id, class_name=name, properties=[], format_specific=spec)
            self.blocks.append(block)
            return block_id
        if not isinstance(node, MappingNode):
            raise ValueError(f"!!python/{kind} 标签需要映射属性")
        block = ObjectBlock(id=block_id, class_name=name, properties=[], format_specific=spec)
        self.blocks.append(block)
        for key_node, val_node in node.value:
            if not isinstance(key_node, ScalarNode):
                raise ValueError("对象属性名必须是标量")
            key = str(key_node.value)
            if str(getattr(val_node, "tag", "")).startswith(TAG_PREFIX):
                target_id = self._build_tagged(val_node)
                props_val = ValueNode(kind="object_ref", value=target_id, type_tag="object_ref")
            else:
                props_val = self._value_node(val_node)
            properties.append(Property(name=key, value=props_val))
        block.properties = properties
        return block_id

    def _build_tagged(self, node: Any) -> str:
        kind, module, name = self._tag_kind(node)
        return self._build_block(node, kind, module, name)

    def _value_node(self, node: Any) -> ValueNode:
        if str(getattr(node, "tag", "")).startswith(TAG_PREFIX):
            target = self._build_tagged(node)
            return ValueNode(kind="object_ref", value=target, type_tag="object_ref")
        if isinstance(node, MappingNode):
            mapping: dict[str, Any] = {}
            for key_node, val_node in node.value:
                key = str(key_node.value)
                mapping[key] = self._raw_with_refs(val_node)
            return ValueNode(kind="map", value=mapping, type_tag="map")
        if isinstance(node, SequenceNode):
            return ValueNode(kind="array", value=[self._raw_with_refs(item) for item in node.value], type_tag="array")
        if isinstance(node, ScalarNode):
            return _scalar_node_to_node(node)
        return ValueNode(kind="null", value=None, type_tag="null")

    def _raw(self, node: Any) -> Any:
        if str(getattr(node, "tag", "")).startswith(TAG_PREFIX):
            target = self._build_tagged(node)
            return {"__ref__": target}
        if isinstance(node, SequenceNode):
            return [self._raw(item) for item in node.value]
        if isinstance(node, MappingNode):
            return {str(k.value): self._raw(v) for k, v in node.value}
        if isinstance(node, ScalarNode):
            return _scalar_value(node)
        return None

    def _raw_with_refs(self, node: Any) -> Any:
        if str(getattr(node, "tag", "")).startswith(TAG_PREFIX):
            target = self._build_tagged(node)
            return {"__ref__": target}
        if isinstance(node, SequenceNode):
            return [self._raw_with_refs(item) for item in node.value]
        if isinstance(node, MappingNode):
            return {str(k.value): self._raw_with_refs(v) for k, v in node.value}
        if isinstance(node, ScalarNode):
            return _scalar_value(node)
        return None


def _scalar_value(node: ScalarNode) -> Any:
    tag = str(node.tag)
    value = str(node.value)
    if tag.endswith(":null"):
        return None
    if tag.endswith(":bool"):
        return value.lower() in ("true", "yes", "on")
    if tag.endswith(":int"):
        try:
            return int(value, 0)
        except ValueError:
            return value
    if tag.endswith(":float"):
        try:
            return float(value)
        except ValueError:
            return value
    if tag.endswith(":binary"):
        return base64.b64decode("".join(value.split()))
    return value


def _scalar_node_to_node(node: ScalarNode) -> ValueNode:
    tag = str(node.tag)
    value = _scalar_value(node)
    if tag.endswith(":null"):
        return ValueNode(kind="null", value=None, type_tag="null")
    if tag.endswith(":bool"):
        return ValueNode(kind="literal", value=bool(value), type_tag="bool")
    if tag.endswith(":int"):
        return ValueNode(kind="literal", value=int(value), type_tag="int") if isinstance(value, int) else ValueNode(kind="literal", value=str(value), type_tag="string")
    if tag.endswith(":float"):
        return ValueNode(kind="literal", value=float(value), type_tag="float") if isinstance(value, (int, float)) else ValueNode(kind="literal", value=str(value), type_tag="string")
    if tag.endswith(":binary"):
        return ValueNode(kind="bytes", value=bytes(value), type_tag="bytes")
    return ValueNode(kind="literal", value=str(value), type_tag="string")


def _raw_refs(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, dict):
        if set(value.keys()) == {"__ref__"}:
            return [str(value["__ref__"])]
        for item in value.values():
            out.extend(_raw_refs(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_raw_refs(item))
    return out


def _nested_refs(value: Any, value_type: str) -> list[str]:
    out: list[str] = []
    if value_type == "array" and isinstance(value, list):
        for item in value:
            out.extend(_raw_refs(item))
    elif value_type == "map" and isinstance(value, dict):
        for item in value.values():
            out.extend(_raw_refs(item))
    return out


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out
