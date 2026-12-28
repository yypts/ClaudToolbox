"""Ruby Marshal 4.8 payload builder and a non-executing parser."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Any

from deser_tui.core.encoding import find_placeholders, hexdump
from deser_tui.core.graph import ObjectBlock, ObjectGraph, Property, ValueNode
from deser_tui.core.validator import reachable_ids, structural_errors
from deser_tui.formats.base import FormatBuilder, SerializationError

RUBY_HEADER = b"\x04\x08"
FIXNUM_MIN = -(2**30)
FIXNUM_MAX = 2**30 - 1


# ---------------------------------------------------------------------------
# Primitive wire helpers
# ---------------------------------------------------------------------------

def marshal_long(n: int) -> bytes:
    """Ruby marshal's packed integer used for lengths and small fixnums."""
    if n == 0:
        return b"\x00"
    if 1 <= n <= 122:
        return bytes([n + 5])
    if -123 <= n <= -1:
        return bytes([(n - 5) & 0xFF])
    if n > 0:
        length = max(1, (n.bit_length() + 7) // 8)
        raw = n.to_bytes(length, "little", signed=False)
        return bytes([length]) + raw
    length = 1
    while not (-(1 << (8 * length - 1)) <= n <= (1 << (8 * length - 1)) - 1):
        length += 1
    return bytes([(-length) & 0xFF]) + n.to_bytes(length, "little", signed=True)


def marshal_integer(n: int) -> bytes:
    """Return the payload for a Ruby Integer (Fixnum or Bignum)."""
    if FIXNUM_MIN <= n <= FIXNUM_MAX:
        return b"i" + marshal_long(n)
    sign = b"-" if n < 0 else b"+"
    magnitude = abs(n)
    raw = magnitude.to_bytes(max(1, (magnitude.bit_length() + 7) // 8), "little")
    if len(raw) % 2:
        raw += b"\x00"
    words = len(raw) // 2
    return b"l" + sign + marshal_long(words) + raw


def marshal_symbol(name: str) -> bytes:
    raw = name.encode("utf-8")
    return b":" + marshal_long(len(raw)) + raw


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

class _RubyWriter:
    def __init__(self, graph: ObjectGraph) -> None:
        self.graph = graph
        self.blocks = {b.id: b for b in graph.blocks}
        self.buf = bytearray(RUBY_HEADER)
        self.next_link = 0
        self.block_links: dict[str, int] = {}
        self.in_progress: set[str] = set()

    def _link(self) -> int:
        index = self.next_link
        self.next_link += 1
        return index

    def write_root(self) -> None:
        root = self.graph.root_id
        if root not in self.blocks:
            raise SerializationError("根对象不存在")
        self.write_block(root)

    def write_block(self, block_id: str) -> None:
        if block_id in self.block_links:
            self.buf.extend(b"@" + marshal_long(self.block_links[block_id]))
            return
        if block_id in self.in_progress:
            raise SerializationError(f"Ruby 块 {block_id} 尚未注册链接，无法处理循环引用")
        block = self.blocks.get(block_id)
        if block is None:
            raise SerializationError(f"Ruby 块不存在：{block_id!r}")
        if not block.class_name.strip():
            raise SerializationError(f"块 {block_id} 缺少类名")
        self.in_progress.add(block_id)
        self.block_links[block_id] = self._link()  # register before ivars
        self.buf.extend(b"o")
        self.buf.extend(marshal_symbol(block.class_name))
        self.buf.extend(marshal_long(len(block.properties)))
        for prop in block.properties:
            name = prop.name[1:] if prop.name.startswith("@") else prop.name
            if not name:
                raise SerializationError(f"块 {block_id} 存在空的 Ruby 实例变量名")
            self.buf.extend(marshal_symbol("@" + name))
            self.write_value(prop.value)
        self.in_progress.discard(block_id)

    def write_value(self, node: ValueNode) -> None:
        vt = node.value_type()
        if vt == "object_ref":
            self.write_block(str(node.value))
        elif vt == "string":
            raw = node.value if isinstance(node.value, (bytes, bytearray)) else str(node.value).encode("utf-8")
            self._write_string(bytes(raw))
        elif vt == "bytes":
            raw = node.value if isinstance(node.value, (bytes, bytearray)) else str(node.value).encode("utf-8")
            self._write_string(bytes(raw))
        elif vt == "int":
            self.buf.extend(marshal_integer(int(node.value)))
        elif vt == "float":
            self._write_float(float(node.value))
        elif vt == "bool":
            self.buf.extend(b"T" if node.value else b"F")
        elif vt == "null":
            self.buf.extend(b"0")
        elif vt == "array":
            self._write_array(node.value)
        elif vt == "map":
            self._write_hash(node.value)
        else:  # pragma: no cover
            raise SerializationError(f"Ruby Marshal 不支持的值类型：{vt}")

    def _write_string(self, raw: bytes) -> None:
        self._link()
        self.buf.extend(b'"' + marshal_long(len(raw)) + raw)

    def _write_float(self, value: float) -> None:
        if math.isnan(value):
            text = "NaN"
        elif math.isinf(value):
            text = "Infinity" if value > 0 else "-Infinity"
        else:
            text = repr(float(value))
        raw = text.encode("ascii")
        self.buf.extend(b"f" + marshal_long(len(raw)) + raw)

    def _write_array(self, value: Any) -> None:
        if not isinstance(value, list):
            raise SerializationError("Ruby array 必须是 JSON 数组")
        self._link()
        self.buf.extend(b"[" + marshal_long(len(value)))
        for item in value:
            self._write_raw(item)

    def _write_hash(self, value: Any) -> None:
        if not isinstance(value, dict):
            raise SerializationError("Ruby hash 必须是 JSON 对象")
        self._link()
        self.buf.extend(b"{" + marshal_long(len(value)))
        for key, item in value.items():
            self._write_raw(key)
            self._write_raw(item)

    def _write_raw(self, item: Any) -> None:
        if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
            self.write_block(str(item["__ref__"]))
        elif item is None:
            self.buf.extend(b"0")
        elif isinstance(item, bool):
            self.buf.extend(b"T" if item else b"F")
        elif isinstance(item, int):
            self.buf.extend(marshal_integer(item))
        elif isinstance(item, float):
            self._write_float(item)
        elif isinstance(item, str):
            self._write_string(item.encode("utf-8"))
        elif isinstance(item, (bytes, bytearray)):
            self._write_string(bytes(item))
        elif isinstance(item, list):
            self._write_array(item)
        elif isinstance(item, dict):
            self._write_hash(item)
        else:
            raise SerializationError(f"Ruby 值不支持嵌套类型：{type(item).__name__}")


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class RubyBuilder(FormatBuilder):
    format_id = "ruby"
    display_name = "Ruby Marshal"
    file_extension = ".marshal"
    text_output = False

    def __init__(self) -> None:
        self.last_error = ""

    def errors(self, graph: ObjectGraph) -> list[str]:
        errs: list[str] = []
        blocks = {b.id: b for b in graph.blocks}
        for block in graph.blocks:
            if not block.class_name.strip():
                errs.append(f"块 {block.id} 缺少类名。")
            normalized: set[str] = set()
            for prop in block.properties:
                name = prop.name[1:] if prop.name.startswith("@") else prop.name
                if not name:
                    errs.append(f"块 {block.id} 存在空实例变量名。")
                if name in normalized:
                    errs.append(f"块 {block.id} 的实例变量名重复：@{name}")
                normalized.add(name)
                vt = prop.value.value_type()
                if vt == "object_ref" and (not isinstance(prop.value.value, str) or prop.value.value not in blocks):
                    errs.append(f"块 {block.id} 属性 {prop.name} 引用了不存在的块 {prop.value.value!r}。")
                for target in _nested_refs(prop.value.value, vt):
                    if target not in blocks:
                        errs.append(f"块 {block.id} 属性 {prop.name} 内嵌引用了不存在的块 {target!r}。")
                if vt == "int":
                    try:
                        int(prop.value.value)
                    except (TypeError, ValueError):
                        errs.append(f"块 {block.id} 属性 {prop.name} 不是整数。")
                elif vt == "float":
                    try:
                        float(prop.value.value)
                    except (TypeError, ValueError):
                        errs.append(f"块 {block.id} 属性 {prop.name} 不是浮点数。")
        return _dedupe(errs)

    def validate(self, graph: ObjectGraph) -> list[str]:
        warnings: list[str] = []
        for block in graph.blocks:
            names: dict[str, int] = {}
            for prop in block.properties:
                name = prop.name[1:] if prop.name.startswith("@") else prop.name
                names[name] = names.get(name, 0) + 1
            for name, count in names.items():
                if count > 1 and name:
                    warnings.append(f"块 {block.id} 的实例变量 @{name} 重复出现 {count} 次，后者会覆盖前者。")
            if not block.class_name[:1].isupper():
                warnings.append(f"块 {block.id} 的类名 {block.class_name!r} 通常应以大写字母开头。")
        warnings.extend(self.placeholder_warnings(graph))
        if graph.blocks:
            for block in graph.blocks:
                if block.id not in reachable_ids(graph):
                    warnings.append(f"块 {block.id} 未被根对象引用，不会出现在 Ruby Marshal 数据中。")
        return _dedupe(warnings)

    def generate(self, graph: ObjectGraph) -> bytes:
        errs = structural_errors(graph) + self.errors(graph)
        if errs:
            raise SerializationError("；".join(errs))
        if graph.format_version and graph.format_version not in ("4.8", "4.08", "08"):
            raise SerializationError(f"仅支持 Ruby Marshal 4.8，当前格式版本：{graph.format_version!r}")
        writer = _RubyWriter(graph)
        writer.write_root()
        return bytes(writer.buf)

    def preview_text(self, data: bytes) -> str:
        return hexdump(data)

    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        self.last_error = ""
        try:
            parser = _RubyParser(data)
            value = parser.parse()
            if not isinstance(value, _RObj):
                raise ValueError("根值不是 Ruby 自定义对象（o:），无法映射为对象块")
            return _graph_from_ruby(value)
        except Exception as exc:
            self.last_error = f"Ruby Marshal 反向解析失败：{exc}"
            return None


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

@dataclass
class _RObj:
    class_name: str
    attrs: list[tuple[str, Any]] = field(default_factory=list)


@dataclass
class _RSymbol:
    name: str


class _RubyParser:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.links: list[Any] = []
        self.symbols: list[str] = []

    def _byte(self) -> int:
        if self.pos >= len(self.data):
            raise ValueError("数据意外结束")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def _read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("长度超出数据范围")
        raw = self.data[self.pos : self.pos + n]
        self.pos += n
        return raw

    def _long(self) -> int:
        first = self._byte()
        signed = first - 256 if first > 127 else first
        if first == 0:
            return 0
        if first >= 5 and first <= 127:
            return first - 5
        if 0x80 <= first <= 0xFA:
            # 0x80 == -123, 0xFA == -1
            return first - 256 + 5
        # 0xFB..0xFF are negative length markers (-5..-1)
        length = 256 - first
        raw = self._read(length)
        return int.from_bytes(raw, "little", signed=True)

    def _read_symbol_payload(self) -> str:
        length = self._long()
        raw = self._read(length)
        name = raw.decode("utf-8", errors="replace")
        self.symbols.append(name)
        return name

    def parse(self) -> Any:
        if self._read(2) != RUBY_HEADER:
            raise ValueError("不是 Ruby Marshal 4.8 数据（缺少 04 08 头）")
        value = self._value()
        if self.pos != len(self.data):
            raise ValueError(f"根值之后有多余数据（偏移 {self.pos}）")
        return value

    def _register_link(self, placeholder: Any) -> Any:
        self.links.append(placeholder)
        return placeholder

    def _value(self) -> Any:
        token = chr(self._byte())
        if token == "0":
            return None
        if token == "T":
            return True
        if token == "F":
            return False
        if token == "i":
            return self._long()
        if token == "l":
            sign = chr(self._byte())
            if sign not in "+-":
                raise ValueError("Bignum 符号无效")
            words = self._long()
            raw = self._read(words * 2)
            magnitude = int.from_bytes(raw, "little", signed=False)
            return -magnitude if sign == "-" else magnitude
        if token == "f":
            length = self._long()
            text = self._read(length).decode("ascii", errors="replace")
            lowered = text.lower()
            if lowered in ("nan",):
                return float("nan")
            if lowered in ("infinity", "+infinity", "inf"):
                return float("inf")
            if lowered in ("-infinity", "-inf"):
                return float("-inf")
            return float(text)
        if token == ":":
            return _RSymbol(self._read_symbol_payload())
        if token == ";":
            idx = self._long()
            if not 0 <= idx < len(self.symbols):
                raise ValueError(f"符号链接越界：{idx}")
            return _RSymbol(self.symbols[idx])
        if token == '"':
            length = self._long()
            raw = self._read(length)
            holder: list[Any] = [None]
            self._register_link(holder)
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("latin-1")
            holder[0] = text
            return text
        if token == "[":
            count = self._long()
            arr: list[Any] = []
            self._register_link(arr)
            for _ in range(count):
                arr.append(self._value())
            return arr
        if token == "{":
            count = self._long()
            mapping: dict[Any, Any] = {}
            self._register_link(mapping)
            for _ in range(count):
                key = self._value()
                val = self._value()
                if isinstance(key, _RSymbol):
                    key = key.name
                mapping[key] = val
            return mapping
        if token == "o":
            class_name = self._symbol_value()
            obj = _RObj(class_name)
            self._register_link(obj)
            count = self._long()
            for _ in range(count):
                ivar = self._symbol_value()
                if not ivar.startswith("@"):
                    raise ValueError(f"无效实例变量名：{ivar!r}")
                obj.attrs.append((ivar[1:], self._value()))
            return obj
        if token == "@":
            idx = self._long()
            if not 0 <= idx < len(self.links):
                raise ValueError(f"对象链接越界：{idx}")
            return self.links[idx]
        if token == "I":
            inner = self._value()
            count = self._long()
            for _ in range(count):
                self._value()  # ivar name
                self._value()  # ivar value
            return inner
        if token in ("U", "u"):
            self._symbol_value()
            return self._value()
        raise ValueError(f"不支持的 Ruby Marshal 标记 {token!r}（偏移 {self.pos - 1}）")

    def _symbol_value(self) -> str:
        value = self._value()
        if not isinstance(value, _RSymbol):
            raise ValueError("此处需要符号")
        return value.name


def _graph_from_ruby(root: _RObj) -> ObjectGraph:
    blocks: list[ObjectBlock] = []
    mapping: dict[int, str] = {}
    counter = 0

    def convert(obj: _RObj) -> str:
        nonlocal counter
        existing = mapping.get(id(obj))
        if existing is not None:
            return existing
        counter += 1
        block_id = f"obj{counter}"
        mapping[id(obj)] = block_id
        block = ObjectBlock(id=block_id, class_name=obj.class_name, properties=[])
        blocks.append(block)
        for name, val in obj.attrs:
            block.properties.append(Property(name=name, value=_ruby_node(val, convert)))
        return block_id

    root_id = convert(root)
    return ObjectGraph(blocks=blocks, root_id=root_id, format="ruby", format_version="4.8")


def _ruby_node(value: Any, convert: Any) -> ValueNode:
    if isinstance(value, _RObj):
        return ValueNode(kind="object_ref", value=convert(value), type_tag="object_ref")
    if isinstance(value, _RSymbol):
        return ValueNode(kind="literal", value=value.name, type_tag="string")
    if value is None:
        return ValueNode(kind="null", value=None, type_tag="null")
    if isinstance(value, bool):
        return ValueNode(kind="literal", value=value, type_tag="bool")
    if isinstance(value, int):
        return ValueNode(kind="literal", value=value, type_tag="int")
    if isinstance(value, float):
        return ValueNode(kind="literal", value=value, type_tag="float")
    if isinstance(value, str):
        return ValueNode(kind="literal", value=value, type_tag="string")
    if isinstance(value, (bytes, bytearray)):
        return ValueNode(kind="bytes", value=bytes(value), type_tag="bytes")
    if isinstance(value, list):
        return ValueNode(kind="array", value=[_ruby_nested(x, convert) for x in value], type_tag="array")
    if isinstance(value, dict):
        converted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, _RSymbol):
                key = key.name
            if not isinstance(key, str):
                key = str(key)
            converted[key] = _ruby_nested(item, convert)
        return ValueNode(kind="map", value=converted, type_tag="map")
    return ValueNode(kind="literal", value=str(value), type_tag="string")


def _ruby_nested(value: Any, convert: Any) -> Any:
    if isinstance(value, _RObj):
        return {"__ref__": convert(value)}
    if isinstance(value, _RSymbol):
        return value.name
    if isinstance(value, list):
        return [_ruby_nested(x, convert) for x in value]
    if isinstance(value, dict):
        return {str(k): _ruby_nested(v, convert) for k, v in value.items()}
    return value


def _nested_refs(value: Any, value_type: str) -> list[str]:
    out: list[str] = []
    items: list[Any] = []
    if value_type == "array" and isinstance(value, list):
        items = value
    elif value_type == "map" and isinstance(value, dict):
        items = list(value.values())
    for item in items:
        out.extend(_nested_item_refs(item))
    return out


def _nested_item_refs(item: Any) -> list[str]:
    if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
        return [str(item["__ref__"])]
    if isinstance(item, list):
        out: list[str] = []
        for sub in item:
            out.extend(_nested_item_refs(sub))
        return out
    if isinstance(item, dict):
        out = []
        for sub in item.values():
            out.extend(_nested_item_refs(sub))
        return out
    return []


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out
