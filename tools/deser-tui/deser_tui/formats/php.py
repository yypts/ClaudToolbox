"""PHP serialize() payload builder and a non-executing parser."""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass
from typing import Any

from deser_tui.core.encoding import find_placeholders, text_preview_bytes
from deser_tui.core.graph import ObjectBlock, ObjectGraph, Property, ValueNode
from deser_tui.core.validator import reachable_ids, structural_errors
from deser_tui.formats.base import FormatBuilder, SerializationError

VALID_VISIBILITIES = ("public", "protected", "private")
PHP_INT_MIN = -(2**63)
PHP_INT_MAX = 2**63 - 1


class PhpParseError(ValueError):
    pass


def _as_bytes(text: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SerializationError(f"字符串无法按 UTF-8 编码：{exc}") from exc


def _enc_string_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return _as_bytes(str(value))


def _serialized_property_name(prop: Property, block: ObjectBlock) -> bytes:
    vis = prop.value.php_visibility or "public"
    base = _as_bytes(prop.name)
    if vis == "protected":
        return b"\x00*\x00" + base
    if vis == "private":
        owner = prop.value.owner_class or block.class_name
        return b"\x00" + _as_bytes(owner) + b"\x00" + base
    return base


class _PhpWriter:
    def __init__(self, graph: ObjectGraph) -> None:
        self.graph = graph
        self.blocks: dict[str, ObjectBlock] = {b.id: b for b in graph.blocks}
        self.buf = bytearray()
        self.counter = 0
        self.object_index: dict[str, int] = {}
        self.active: set[str] = set()

    def _next_index(self) -> int:
        self.counter += 1
        return self.counter

    def _emit_string(self, data: bytes) -> None:
        self.buf.extend(b"s:" + str(len(data)).encode("ascii") + b':"' + data + b'";')

    def _emit_int(self, value: int) -> None:
        self.buf.extend(b"i:" + str(int(value)).encode("ascii") + b";")

    def _emit_float(self, value: float) -> None:
        if math.isnan(value):
            text = "NAN"
        elif math.isinf(value):
            text = "INF" if value > 0 else "-INF"
        else:
            text = repr(float(value))
        self.buf.extend(b"d:" + text.encode("ascii") + b";")

    def write_value(self, node: ValueNode) -> None:
        vt = node.value_type()
        if vt == "object_ref":
            self._write_object_ref(node)
            return
        self._next_index()  # every non-reference value occupies a PHP var slot
        if vt == "string":
            self._emit_string(_enc_string_bytes(node.value))
        elif vt == "bytes":
            self._emit_string(_enc_string_bytes(node.value))
        elif vt == "int":
            self._emit_int(node.value)
        elif vt == "float":
            self._emit_float(float(node.value))
        elif vt == "bool":
            self.buf.extend(b"b:1;" if bool(node.value) else b"b:0;")
        elif vt == "null":
            self.buf.extend(b"N;")
        elif vt == "array":
            self._write_array(node.value, associative=False)
        elif vt == "map":
            self._write_array(node.value, associative=True)
        else:  # pragma: no cover - guarded by validation
            raise SerializationError(f"PHP 不支持的值类型：{vt}")

    def _write_array(self, value: Any, associative: bool) -> None:
        if associative:
            if not isinstance(value, dict):
                raise SerializationError("map 值必须是 JSON 对象")
            items = list(value.items())
        else:
            if not isinstance(value, list):
                raise SerializationError("array 值必须是 JSON 数组")
            items = list(enumerate(value))
        self.buf.extend(b"a:" + str(len(items)).encode("ascii") + b":{")
        for key, item in items:
            if isinstance(key, bool):
                self._emit_int(int(key))
            elif isinstance(key, int):
                self._emit_int(key)
            else:
                self._emit_string(_as_bytes(str(key)))
            self._write_nested(item)
        self.buf.extend(b"}")

    def _write_nested(self, item: Any) -> None:
        if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
            self._write_object_ref(ValueNode(kind="object_ref", value=str(item["__ref__"]), type_tag="object_ref"))
            return
        if isinstance(item, dict):
            self._next_index()
            self._write_array(item, associative=True)
            return
        if isinstance(item, list):
            self._next_index()
            self._write_array(item, associative=False)
            return
        if item is None:
            self._next_index()
            self.buf.extend(b"N;")
        elif isinstance(item, bool):
            self._next_index()
            self.buf.extend(b"b:1;" if item else b"b:0;")
        elif isinstance(item, int):
            self._next_index()
            self._emit_int(item)
        elif isinstance(item, float):
            self._next_index()
            self._emit_float(item)
        else:
            self._next_index()
            self._emit_string(_enc_string_bytes(item))

    def _write_object_ref(self, node: ValueNode) -> None:
        target = str(node.value or "")
        if target not in self.blocks:
            raise SerializationError(f"引用了不存在的块：{target!r}")
        if target in self.object_index:
            ref_type = "r" if node.php_ref_type == "r" else "R"
            self.buf.extend(ref_type.encode("ascii") + b":" + str(self.object_index[target]).encode("ascii") + b";")
            if ref_type == "r":
                # PHP counts a repeated non-reference object as a new slot.
                self._next_index()
            return
        # First occurrence of the target: emit the complete object and remember its slot.
        self._write_object(target)

    def write_root(self) -> None:
        root = self.graph.root_id
        if root not in self.blocks:
            raise SerializationError("根对象不存在")
        self._write_object(root)

    def _write_object(self, block_id: str) -> None:
        if block_id in self.object_index:
            idx = self.object_index[block_id]
            self.buf.extend(b"R:" + str(idx).encode("ascii") + b";")
            return
        if block_id in self.active:
            raise SerializationError(f"检测到未注册句柄的循环引用：{block_id}")
        block = self.blocks[block_id]
        class_name = _as_bytes(block.class_name)
        if not block.class_name.strip():
            raise SerializationError(f"块 {block_id} 缺少类名")
        index = self._next_index()
        self.object_index[block_id] = index
        serializable = bool(block.format_specific.get("serializable", False))
        if serializable:
            raw = block.format_specific.get("serialized_output", "{SERIALIZE_OUTPUT}")
            if not isinstance(raw, str):
                raw = str(raw)
            encoding = block.format_specific.get("serialized_encoding", "utf-8")
            try:
                raw_bytes = raw.encode(encoding)
            except (LookupError, UnicodeEncodeError) as exc:
                raise SerializationError(f"块 {block_id} 的 Serializable 原始数据无法编码：{exc}") from exc
            self.buf.extend(b"C:" + str(len(class_name)).encode() + b':"' + class_name + b'":')
            self.buf.extend(str(len(raw_bytes)).encode() + b":{" + raw_bytes + b"}")
            return
        self.active.add(block_id)
        self.buf.extend(b"O:" + str(len(class_name)).encode() + b':"' + class_name + b'":')
        self.buf.extend(str(len(block.properties)).encode("ascii") + b":{")
        for prop in block.properties:
            key = _serialized_property_name(prop, block)
            self.buf.extend(b"s:" + str(len(key)).encode("ascii") + b':"' + key + b'";')
            self.write_value(prop.value)
        self.buf.extend(b"}")
        self.active.discard(block_id)


class PhpBuilder(FormatBuilder):
    format_id = "php"
    display_name = "PHP serialize"
    file_extension = ".php"
    text_output = True

    def errors(self, graph: ObjectGraph) -> list[str]:
        errs: list[str] = []
        blocks = {b.id: b for b in graph.blocks}
        for block in graph.blocks:
            if not block.id.strip():
                continue
            if not block.class_name.strip():
                errs.append(f"块 {block.id} 缺少类名。")
            for prop in block.properties:
                p = prop.value
                label = f"块 {block.id} 属性 {prop.name or '(空)'}"
                if not prop.name:
                    errs.append(f"块 {block.id} 存在空属性名。")
                if p.php_visibility not in VALID_VISIBILITIES:
                    errs.append(f"{label} 的可见性无效：{p.php_visibility!r}。")
                if p.php_ref_type not in ("R", "r"):
                    errs.append(f"{label} 的引用类型必须是 R 或 r。")
                vt = p.value_type()
                if vt == "object_ref":
                    if not isinstance(p.value, str) or p.value not in blocks:
                        errs.append(f"{label} 引用了不存在的块 {p.value!r}。")
                elif vt == "int":
                    if isinstance(p.value, bool) or not isinstance(p.value, int):
                        errs.append(f"{label} 的值不是整数。")
                    elif not (PHP_INT_MIN <= p.value <= PHP_INT_MAX):
                        errs.append(f"{label} 超出 64 位 PHP 整数范围。")
                elif vt == "float":
                    if isinstance(p.value, bool) or not isinstance(p.value, (int, float)):
                        errs.append(f"{label} 的值不是浮点数。")
                elif vt == "array" and not isinstance(p.value, list):
                    errs.append(f"{label} 的数组值必须是列表。")
                elif vt == "map" and not isinstance(p.value, dict):
                    errs.append(f"{label} 的映射值必须是对象/字典。")
                elif vt == "bool" and not isinstance(p.value, bool):
                    errs.append(f"{label} 的布尔值无效。")
                for nested in _nested_refs(p.value, vt):
                    if nested not in blocks:
                        errs.append(f"{label} 内嵌引用了不存在的块 {nested!r}。")
            if block.format_specific.get("serializable", False):
                raw = block.format_specific.get("serialized_output", "")
                if not isinstance(raw, str) or raw == "":
                    errs.append(f"块 {block.id} 标记为 Serializable，但没有填写序列化原始数据。")
        return _dedupe(errs)

    def validate(self, graph: ObjectGraph) -> list[str]:
        warnings: list[str] = []
        for block in graph.blocks:
            seen_keys: dict[bytes, int] = {}
            for prop in block.properties:
                key = _serialized_property_name(prop, block)
                if key in seen_keys:
                    warnings.append(
                        f"块 {block.id} 存在重复的序列化属性名 {prop.name!r}（可见性/属主相同），后写入的值会生效。"
                    )
                seen_keys[key] = seen_keys.get(key, 0) + 1
            names_by_visibility: dict[tuple[str, str], set[str]] = {}
            for prop in block.properties:
                names_by_visibility.setdefault((prop.value.php_visibility, prop.value.owner_class), set()).add(prop.name)
            plain_names: dict[str, set[tuple[str, str]]] = {}
            for (vis, owner), names in names_by_visibility.items():
                for name in names:
                    plain_names.setdefault(name, set()).add((vis, owner))
            for name, variants in plain_names.items():
                if len(variants) > 1:
                    warnings.append(
                        f"块 {block.id} 中同名属性 {name!r} 使用了不同可见性/属主，将生成两个独立属性，PHP 允许但请确认。"
                    )
        warnings.extend(self.placeholder_warnings(graph))
        if graph.blocks:
            reachable = reachable_ids(graph)
            for block in graph.blocks:
                if block.id not in reachable:
                    warnings.append(f"块 {block.id} 未被根对象引用，不会出现在生成的载荷中。")
            # Serializable C blocks never serialize properties; make that explicit.
            for block in graph.blocks:
                if block.format_specific.get("serializable", False) and block.properties:
                    warnings.append(f"块 {block.id} 使用 C: 格式，属性列表会被忽略。")
        return _dedupe(warnings)

    def generate(self, graph: ObjectGraph) -> bytes:
        errs = structural_errors(graph) + self.errors(graph)
        if errs:
            raise SerializationError("；".join(errs))
        writer = _PhpWriter(graph)
        writer.write_root()
        return bytes(writer.buf)

    def preview_text(self, data: bytes) -> str:
        return text_preview_bytes(data)

    def text_view(self, data: bytes) -> str:
        return text_preview_bytes(data)

    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        try:
            return _PhpParser(data).parse()
        except (PhpParseError, SerializationError, ValueError, IndexError) as first_exc:
            self.last_error = str(first_exc)
            # Users often paste payloads copied from source code, where NUL bytes
            # are written as the two characters \0. Retry after decoding common
            # backslash escapes; this only runs when the literal bytes failed.
            if b"\\0" in data or b"\\x" in data:
                decoded = _unescape_php_blob(data)
                try:
                    return _PhpParser(decoded).parse()
                except (PhpParseError, SerializationError, ValueError, IndexError) as second_exc:
                    self.last_error = f"{first_exc}；按转义文本重试仍失败：{second_exc}"
            return None


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _nested_refs(value: Any, value_type: str) -> list[str]:
    out: list[str] = []
    if value_type == "array" and isinstance(value, list):
        for item in value:
            out.extend(_nested_refs_item(item))
    elif value_type == "map" and isinstance(value, dict):
        for item in value.values():
            out.extend(_nested_refs_item(item))
    return out


def _nested_refs_item(item: Any) -> list[str]:
    if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
        return [str(item["__ref__"])]
    if isinstance(item, list):
        out: list[str] = []
        for sub in item:
            out.extend(_nested_refs_item(sub))
        return out
    if isinstance(item, dict):
        out = []
        for sub in item.values():
            out.extend(_nested_refs_item(sub))
        return out
    return []


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

@dataclass
class _ObjRef:
    block_id: str
    ref_type: str = "R"


class _PhpParser:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.counter = 0
        self.value_by_index: dict[int, Any] = {}
        self.blocks: list[ObjectBlock] = []
        self._block_seq = 0

    def parse(self) -> ObjectGraph:
        root = self._parse_value()
        self._skip_ws()
        if self.pos != len(self.data):
            raise PhpParseError(f"根值之后有多余数据（偏移 {self.pos}）")
        if not isinstance(root, _ObjRef):
            raise PhpParseError("根值不是 PHP 对象（O: 或 C:），无法映射为对象图")
        graph = ObjectGraph(blocks=self.blocks, root_id=root.block_id, format="php", format_version="")
        if not self.blocks:
            raise PhpParseError("未找到对象")
        return graph

    def _skip_ws(self) -> None:
        while self.pos < len(self.data) and self.data[self.pos] in b" \t\r\n":
            self.pos += 1

    def _peek(self) -> int:
        if self.pos >= len(self.data):
            raise PhpParseError("数据意外结束")
        return self.data[self.pos]

    def _expect(self, text: bytes) -> None:
        if not self.data.startswith(text, self.pos):
            snippet = self.data[self.pos : self.pos + 16]
            raise PhpParseError(f"偏移 {self.pos} 处期望 {text!r}，实际为 {snippet!r}")
        self.pos += len(text)

    def _read_until(self, delim: bytes) -> bytes:
        idx = self.data.find(delim, self.pos)
        if idx < 0:
            raise PhpParseError(f"偏移 {self.pos} 处缺少分隔符 {delim!r}")
        out = self.data[self.pos : idx]
        self.pos = idx + len(delim)
        return out

    def _read_length(self) -> int:
        raw = self._read_until(b":")
        try:
            length = int(raw)
        except ValueError as exc:
            raise PhpParseError(f"无效长度：{raw!r}") from exc
        if length < 0:
            raise PhpParseError("长度为负数")
        return length

    def _read_quoted_bytes(self) -> bytes:
        self._expect(b'"')
        out = bytearray()
        while True:
            if self.pos >= len(self.data):
                raise PhpParseError("字符串未闭合")
            ch = self.data[self.pos]
            if ch == 0x22:  # quote
                self.pos += 1
                return bytes(out)
            if ch == 0x5C and self.pos + 1 < len(self.data):
                nxt = self.data[self.pos + 1]
                mapping = {0x22: b'"', 0x5C: b"\\", 0x6E: b"\n", 0x72: b"\r", 0x74: b"\t"}
                if nxt in mapping:
                    out.extend(mapping[nxt])
                    self.pos += 2
                    continue
            out.append(ch)
            self.pos += 1

    def _read_quoted_len(self, length: int) -> bytes:
        self._expect(b'"')
        end = self.pos + length
        if end > len(self.data):
            raise PhpParseError("字符串长度超出数据范围")
        out = self.data[self.pos : end]
        self.pos = end
        self._expect(b'"')
        return out

    def _read_typed_value(self, token: bytes, kind: str) -> Any:
        if token in (b"s", b"S"):
            length = self._read_length()
            raw = self._read_quoted_len(length)
            self._expect(b";")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return raw
        if token == b"i":
            raw = self._read_until(b";")
            try:
                return int(raw)
            except ValueError as exc:
                raise PhpParseError(f"无效整数：{raw!r}") from exc
        if token == b"d":
            raw = self._read_until(b";").decode("ascii", errors="replace")
            try:
                return float(raw)
            except ValueError as exc:
                raise PhpParseError(f"无效浮点数：{raw!r}") from exc
        if token == b"b":
            raw = self._read_until(b";")
            if raw not in (b"0", b"1"):
                raise PhpParseError(f"无效布尔值：{raw!r}")
            return raw == b"1"
        if token == b"N":
            self._expect(b";")
            return None
        raise PhpParseError(f"未知值标记：{kind!r}")

    def _parse_value(self) -> Any:
        self._skip_ws()
        ch = self._peek()
        # References do not necessarily consume a new slot.
        if ch in (ord("R"), ord("r")):
            self.pos += 1
            self._expect(b":")
            raw = self._read_until(b";")
            try:
                target_idx = int(raw)
            except ValueError as exc:
                raise PhpParseError(f"无效引用编号：{raw!r}") from exc
            ref_type = "R" if ch == ord("R") else "r"
            if target_idx not in self.value_by_index:
                raise PhpParseError(f"引用指向不存在的序号 {target_idx}")
            target = self.value_by_index[target_idx]
            if ref_type == "r":
                self.counter += 1  # duplicate object entries occupy a slot
            if isinstance(target, _ObjRef):
                return _ObjRef(target.block_id, ref_type)
            return copy.deepcopy(target)

        index = self.counter + 1
        self.counter = index
        start = self.pos
        token = bytes([ch])
        self.pos += 1
        if token == b"N":
            value: Any = None
            self.pos = start + 1
            self._expect(b";")
        elif token in (b"b", b"i", b"d", b"s"):
            if token == b"s":
                self._expect(b":")
                length = self._read_length()
                raw = self._read_quoted_len(length)
                self._expect(b";")
                try:
                    value = raw.decode("utf-8")
                except UnicodeDecodeError:
                    value = raw
            elif token == b"i":
                self._expect(b":")
                raw = self._read_until(b";")
                try:
                    value = int(raw)
                except ValueError as exc:
                    raise PhpParseError(f"无效整数：{raw!r}") from exc
            elif token == b"d":
                self._expect(b":")
                raw = self._read_until(b";").decode("ascii", errors="replace")
                try:
                    value = float(raw)
                except ValueError as exc:
                    raise PhpParseError(f"无效浮点数：{raw!r}") from exc
            else:
                self._expect(b":")
                raw = self._read_until(b";")
                if raw not in (b"0", b"1"):
                    raise PhpParseError(f"无效布尔值：{raw!r}")
                value = raw == b"1"
        elif token == b"a":
            self._expect(b":")
            count = self._read_length()
            self._expect(b"{")
            items: dict[Any, Any] = {}
            for _ in range(count):
                key = self._parse_key()
                items[key] = self._parse_value()
            self._expect(b"}")
            value = items
        elif token == b"O":
            self.pos = start + 1
            value = self._parse_object()
        elif token == b"C":
            self.pos = start + 1
            value = self._parse_custom_object()
        else:
            raise PhpParseError(f"偏移 {start} 处无法识别的值标记 {token!r}")
        self.value_by_index[index] = value
        return value

    def _parse_key(self) -> Any:
        self._skip_ws()
        token = self._peek()
        if token == ord("i"):
            self.pos += 1
            self._expect(b":")
            raw = self._read_until(b";")
            try:
                return int(raw)
            except ValueError as exc:
                raise PhpParseError(f"无效数组键：{raw!r}") from exc
        if token == ord("s"):
            self.pos += 1
            self._expect(b":")
            length = self._read_length()
            raw = self._read_quoted_len(length)
            self._expect(b";")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return raw
        raise PhpParseError(f"无效的数组键标记：{bytes([token])!r}")

    def _next_block_id(self) -> str:
        self._block_seq += 1
        return f"obj{self._block_seq}"

    def _parse_object(self) -> _ObjRef:
        self._expect(b":")
        class_len = self._read_length()
        self._expect(b'"')
        class_raw = self.data[self.pos : self.pos + class_len]
        if len(class_raw) != class_len:
            raise PhpParseError("类名长度超出数据范围")
        self.pos += class_len
        self._expect(b'":')
        count = self._read_length()
        self._expect(b"{")
        block_id = self._next_block_id()
        block = ObjectBlock(id=block_id, class_name=class_raw.decode("utf-8", errors="replace"), properties=[])
        self.blocks.append(block)
        ref = _ObjRef(block_id)
        self.value_by_index[self.counter] = ref
        for _ in range(count):
            self._skip_ws()
            if self._peek() != ord("s"):
                raise PhpParseError(f"对象 {block.class_name} 的属性名不是字符串")
            self.pos += 1
            self._expect(b":")
            key_len = self._read_length()
            raw_key = self._read_quoted_len(key_len)
            self._expect(b";")
            value = self._parse_value()
            name, vis, owner = _decode_property_key(raw_key, block.class_name)
            node = _node_from_php(value)
            node.php_visibility = vis
            node.owner_class = owner
            block.properties.append(Property(name=name, value=node))
        self._expect(b"}")
        return ref

    def _parse_custom_object(self) -> _ObjRef:
        self._expect(b":")
        class_len = self._read_length()
        self._expect(b'"')
        class_raw = self.data[self.pos : self.pos + class_len]
        if len(class_raw) != class_len:
            raise PhpParseError("类名长度超出数据范围")
        self.pos += class_len
        self._expect(b'":')
        data_len = self._read_length()
        self._expect(b"{")
        raw = self.data[self.pos : self.pos + data_len]
        if len(raw) != data_len:
            raise PhpParseError("C: 对象数据长度超出范围")
        self.pos += data_len
        self._expect(b"}")
        block_id = self._next_block_id()
        block = ObjectBlock(
            id=block_id,
            class_name=class_raw.decode("utf-8", errors="replace"),
            properties=[],
            format_specific={
                "serializable": True,
                "serialized_output": raw.decode("latin-1"),
                "serialized_encoding": "latin-1",
            },
            notes="从 C: 自定义序列化对象导入",
        )
        self.blocks.append(block)
        ref = _ObjRef(block_id)
        self.value_by_index[self.counter] = ref
        return ref


def _decode_property_key(raw: bytes, block_class: str) -> tuple[str, str, str]:
    if raw.startswith(b"\x00*\x00"):
        return raw[3:].decode("utf-8", errors="replace"), "protected", ""
    if raw.startswith(b"\x00"):
        rest = raw[1:]
        split = rest.find(b"\x00")
        if split >= 0:
            owner = rest[:split].decode("utf-8", errors="replace")
            return rest[split + 1 :].decode("utf-8", errors="replace"), "private", owner
    return raw.decode("utf-8", errors="replace"), "public", ""


def _node_from_php(value: Any) -> ValueNode:
    if isinstance(value, _ObjRef):
        node = ValueNode(kind="object_ref", value=value.block_id, type_tag="object_ref", php_ref_type=value.ref_type)
        return node
    if value is None:
        return ValueNode(kind="null", value=None, type_tag="null")
    if isinstance(value, bool):
        return ValueNode(kind="literal", value=value, type_tag="bool")
    if isinstance(value, int):
        return ValueNode(kind="literal", value=value, type_tag="int")
    if isinstance(value, float):
        return ValueNode(kind="literal", value=value, type_tag="float")
    if isinstance(value, (bytes, bytearray)):
        return ValueNode(kind="bytes", value=bytes(value), type_tag="bytes")
    if isinstance(value, str):
        return ValueNode(kind="literal", value=value, type_tag="string")
    if isinstance(value, list):
        return ValueNode(kind="array", value=[_nested_from_php(x) for x in value], type_tag="array")
    if isinstance(value, dict):
        converted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, bytes):
                try:
                    key = key.decode("utf-8")
                except UnicodeDecodeError:
                    key = key.decode("latin-1")
            converted[key] = _nested_from_php(item)
        return ValueNode(kind="map", value=converted, type_tag="map")
    return ValueNode(kind="literal", value=str(value), type_tag="string")


def _nested_from_php(item: Any) -> Any:
    if isinstance(item, _ObjRef):
        return {"__ref__": item.block_id}
    if isinstance(item, dict):
        return {k: _nested_from_php(v) for k, v in item.items()}
    if isinstance(item, list):
        return [_nested_from_php(v) for v in item]
    if isinstance(item, bytes):
        try:
            return item.decode("utf-8")
        except UnicodeDecodeError:
            return item.decode("latin-1")
    return item


def _unescape_php_blob(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    mapping = {ord("0"): 0, ord("n"): 10, ord("r"): 13, ord("t"): 9, ord('"'): 34, ord("\\"): 92}
    while i < len(data):
        b = data[i]
        if b == 0x5C and i + 1 < len(data):
            nxt = data[i + 1]
            if nxt == ord("x") and i + 3 < len(data) + 1:
                pair = data[i + 2 : i + 4]
                try:
                    out.append(int(pair, 16))
                    i += 4
                    continue
                except ValueError:
                    pass
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
        out.append(b)
        i += 1
    return bytes(out)
