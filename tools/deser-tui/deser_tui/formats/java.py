"""Java Object Serialization Stream Protocol builder.

The writer implements the subset needed for hand-built object graphs: class
descriptors, inheritance, primitive and object fields, strings, arrays,
references, boxed primitives and HashMap.  It never invokes Java or executes a
deserialization routine.  Import uses javaobj-py3's unmarshaller object directly.
"""

from __future__ import annotations

import hashlib
import io
import math
import struct
from dataclasses import dataclass
from typing import Any

from deser_tui.core.encoding import find_placeholders, hexdump
from deser_tui.core.graph import ObjectBlock, ObjectGraph, Property, ValueNode
from deser_tui.core.validator import reachable_ids, structural_errors
from deser_tui.formats.base import FormatBuilder, SerializationError

# Stream constants
STREAM_MAGIC = b"\xac\xed"
STREAM_VERSION = b"\x00\x05"
TC_NULL = 0x70
TC_REFERENCE = 0x71
TC_CLASSDESC = 0x72
TC_OBJECT = 0x73
TC_STRING = 0x74
TC_ARRAY = 0x75
TC_CLASS = 0x76
TC_BLOCKDATA = 0x77
TC_ENDBLOCKDATA = 0x78
TC_ENUM = 0x7A
TC_LONGSTRING = 0x7C
BASE_HANDLE = 0x7E0000

SC_WRITE_METHOD = 0x01
SC_SERIALIZABLE = 0x02
SC_EXTERNALIZABLE = 0x04
SC_BLOCK_DATA = 0x08

PRIMITIVE_CODES = ("B", "C", "D", "F", "I", "J", "S", "Z")
OBJECT_CODES = ("L", "[")
ALL_CODES = PRIMITIVE_CODES + OBJECT_CODES
WRAPPER_BY_SIGNATURE = {
    "Ljava/lang/Byte;": "Byte",
    "Ljava/lang/Character;": "Character",
    "Ljava/lang/Double;": "Double",
    "Ljava/lang/Float;": "Float",
    "Ljava/lang/Integer;": "Integer",
    "Ljava/lang/Long;": "Long",
    "Ljava/lang/Short;": "Short",
    "Ljava/lang/Boolean;": "Boolean",
}
# Wrapper serialVersionUID constants from OpenJDK 17 java.lang sources.
WRAPPER_INFO: dict[str, tuple[int, str, str | None]] = {
    "Byte": (-7183698231559129828, "B", "java.lang.Number"),
    "Character": (3786198910865385080, "C", None),
    "Double": (-9172774392245257468, "D", "java.lang.Number"),
    "Float": (-2671257302660747028, "F", "java.lang.Number"),
    "Integer": (1360826667806852920, "I", "java.lang.Number"),
    "Long": (4290774380558885855, "J", "java.lang.Number"),
    "Short": (7515723908773894738, "S", "java.lang.Number"),
    "Boolean": (-3665804199014368530, "Z", None),
}
NUMBER_SUID = -8742448824652078965
HASHMAP_SUID = 362498820763181265
HASHMAP_CLASS = "java.util.HashMap"
HASHMAP_SUPER = None

# Classes whose on-wire form requires custom writeObject/Externalizable data.
# A bare field graph cannot represent those classes correctly.
CUSTOM_SERIALIZATION_CLASSES = {
    "java.util.HashMap",
    "java.util.HashSet",
    "java.util.Hashtable",
    "java.util.LinkedHashMap",
    "java.util.LinkedHashSet",
    "java.util.TreeMap",
    "java.util.TreeSet",
    "java.util.ArrayList",
    "java.util.LinkedList",
    "java.util.PriorityQueue",
    "java.util.concurrent.ConcurrentHashMap",
    "java.util.concurrent.ConcurrentSkipListMap",
    "java.util.concurrent.CopyOnWriteArrayList",
    "java.lang.Throwable",
    "java.lang.reflect.Proxy",
    "sun.reflect.annotation.AnnotationInvocationHandler",
    "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
    "java.time.*",
}


# ---------------------------------------------------------------------------
# Modified UTF-8
# ---------------------------------------------------------------------------

def encode_modified_utf8(text: str) -> bytes:
    """Encode a Python string using Java's Modified UTF-8.

    NUL becomes C0 80; supplementary characters travel as two UTF-16 code
    units, each encoded as a three-byte sequence (six bytes in total).
    """
    try:
        units = text.encode("utf-16-be", errors="surrogatepass")
    except UnicodeEncodeError as exc:  # pragma: no cover - defensive
        raise SerializationError(f"字符串无法编码为 UTF-16：{exc}") from exc
    out = bytearray()
    for i in range(0, len(units), 2):
        unit = (units[i] << 8) | units[i + 1]
        if 0x0001 <= unit <= 0x007F:
            out.append(unit)
        elif unit == 0x0000:
            out.extend((0xC0, 0x80))
        elif unit <= 0x07FF:
            out.append(0xC0 | (unit >> 6))
            out.append(0x80 | (unit & 0x3F))
        else:
            out.append(0xE0 | (unit >> 12))
            out.append(0x80 | ((unit >> 6) & 0x3F))
            out.append(0x80 | (unit & 0x3F))
    return bytes(out)


def decode_modified_utf8(data: bytes) -> str:
    """Decode Java Modified UTF-8 (used by tests and diagnostics)."""
    units: list[int] = []
    i = 0
    while i < len(data):
        b = data[i]
        if b < 0x80:
            units.append(b)
            i += 1
        elif (b & 0xE0) == 0xC0:
            if i + 1 >= len(data):
                raise ValueError("truncated modified UTF-8")
            units.append(((b & 0x1F) << 6) | (data[i + 1] & 0x3F))
            i += 2
        elif (b & 0xF0) == 0xE0:
            if i + 2 >= len(data):
                raise ValueError("truncated modified UTF-8")
            units.append(((b & 0x0F) << 12) | ((data[i + 1] & 0x3F) << 6) | (data[i + 2] & 0x3F))
            i += 3
        else:
            raise ValueError(f"invalid modified UTF-8 lead byte 0x{b:02x}")
    raw = bytearray()
    for unit in units:
        raw.extend(((unit >> 8) & 0xFF, unit & 0xFF))
    return bytes(raw).decode("utf-16-be", errors="surrogatepass")


def mutf8_length(text: str) -> int:
    return len(encode_modified_utf8(text))


def compute_array_uid(array_class_name: str) -> int:
    """Default serialVersionUID for an array class (public abstract final)."""
    name_bytes = encode_modified_utf8(array_class_name)
    digest_input = struct.pack(">H", len(name_bytes)) + name_bytes + struct.pack(">I", 0x411)
    digest = hashlib.sha1(digest_input).digest()
    value = int.from_bytes(digest[:8], "little", signed=False)
    return value - (1 << 64) if value >= (1 << 63) else value


# ---------------------------------------------------------------------------
# Java class descriptor model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class JField:
    name: str
    code: str
    signature: str | None = None

    @property
    def is_primitive(self) -> bool:
        return self.code in PRIMITIVE_CODES

    @property
    def sort_key(self) -> tuple[int, str]:
        return (0 if self.is_primitive else 1, self.name)


@dataclass(frozen=True)
class JDef:
    key: tuple
    name: str
    uid: int
    flags: int
    fields: tuple[JField, ...]
    super_key: tuple | None = None


def infer_signature(node: ValueNode) -> str:
    sig = (node.java_signature or "").strip()
    if sig:
        return sig
    vt = node.value_type()
    mapping = {
        "string": "Ljava/lang/String;",
        "int": "Ljava/lang/Integer;",
        "float": "Ljava/lang/Double;",
        "bool": "Ljava/lang/Boolean;",
        "bytes": "[B",
        "array": "[Ljava/lang/Object;",
        "map": "Ljava/util/HashMap;",
        "object_ref": "Ljava/lang/Object;",
    }
    return mapping.get(vt, "Ljava/lang/Object;")


def normalize_field(prop: Property) -> JField:
    node = prop.value
    code = (node.java_type or "").strip()
    if len(code) > 1 and code[0] in OBJECT_CODES:
        code = code[0]
    if not code:
        if node.java_signature.strip().startswith("["):
            code = "["
        elif node.java_signature.strip().startswith("L"):
            code = "L"
        elif node.java_signature.strip()[:1] in PRIMITIVE_CODES:
            code = node.java_signature.strip()[0]
        else:
            code = "I" if node.value_type() == "int" else "L"
    if code not in ALL_CODES:
        raise SerializationError(f"字段 {prop.name!r} 的 java_type 无效：{code!r}")
    if code in OBJECT_CODES:
        sig = infer_signature(node)
        if code == "L" and not (sig.startswith("L") and sig.endswith(";")):
            # A signature like "[I" with type L is contradictory.
            raise SerializationError(f"字段 {prop.name!r} 的 Java 对象签名无效：{sig!r}")
        if code == "[" and not sig.startswith("["):
            raise SerializationError(f"字段 {prop.name!r} 的数组签名必须以 '[' 开头：{sig!r}")
        return JField(prop.name, code, sig)
    return JField(prop.name, code, None)


def parse_uid(raw: Any) -> int | None:
    """Return a signed 64-bit UID; None when blank/invalid (callers validate)."""
    if raw is None:
        return None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip()
        if not text:
            return None
        try:
            value = int(text, 0)
        except ValueError:
            return None
    if -(1 << 63) <= value <= (1 << 63) - 1:
        return value
    if (1 << 63) <= value <= (1 << 64) - 1:
        return value - (1 << 64)
    return None


def _uid_supplied(raw: Any) -> bool:
    if isinstance(raw, bool):
        return False
    if isinstance(raw, int):
        return True
    return bool(str(raw or "").strip())


def coerce_primitive(code: str, value: Any, label: str = "值") -> Any:
    vt = "bool" if isinstance(value, bool) else None
    if code == "Z":
        if isinstance(value, bool):
            return 1 if value else 0
        if value in (0, 1):
            return int(value)
        raise SerializationError(f"{label} 需要布尔值（Z）")
    if code == "C":
        if isinstance(value, str):
            if len(value) != 1:
                raise SerializationError(f"{label} 需要单个字符（C）")
            num = ord(value)
            if num > 0xFFFF:
                raise SerializationError(f"{label} 字符超出 Java char 范围（C）")
            return num
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFF:
            return value
        raise SerializationError(f"{label} 需要单字符或 0..65535 的整数（C）")
    if code in ("D", "F"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SerializationError(f"{label} 需要数值（{code}）")
        return float(value)
    if code in ("B", "I", "J", "S"):
        if isinstance(value, bool) or not isinstance(value, int):
            raise SerializationError(f"{label} 需要整数（{code}）")
        bounds = {
            "B": (-128, 127),
            "S": (-32768, 32767),
            "I": (-(2**31), 2**31 - 1),
            "J": (-(2**63), 2**63 - 1),
        }
        lo, hi = bounds[code]
        if not (lo <= value <= hi):
            raise SerializationError(f"{label} 超出 {code} 类型范围 {lo}..{hi}")
        return value
    raise SerializationError(f"未知基本类型 {code}")


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

class _JavaWriter:
    def __init__(self, graph: ObjectGraph) -> None:
        self.graph = graph
        self.blocks: dict[str, ObjectBlock] = {b.id: b for b in graph.blocks}
        self.buf = bytearray(STREAM_MAGIC + STREAM_VERSION)
        self.next_handle = BASE_HANDLE
        self.defs: dict[tuple, JDef] = {}
        self.desc_handles: dict[tuple, int] = {}
        self.block_handles: dict[str, int] = {}
        self.trace: list[str] = ["0000: AC ED 00 05  STREAM_MAGIC / version 5"]
        self._user_layer_cache: dict[str, tuple[list[ObjectBlock], list[tuple]]] = {}

    # Low-level helpers --------------------------------------------------
    def _alloc(self) -> int:
        handle = self.next_handle
        self.next_handle += 1
        return handle

    def _u1(self, n: int) -> None:
        self.buf.append(n & 0xFF)

    def _u2(self, n: int) -> None:
        self.buf.extend(struct.pack(">H", n & 0xFFFF))

    def _u4(self, n: int) -> None:
        self.buf.extend(struct.pack(">I", n & 0xFFFFFFFF))

    def _u8(self, n: int) -> None:
        self.buf.extend(struct.pack(">Q", n & 0xFFFFFFFFFFFFFFFF))

    def _mutf(self, text: str) -> None:
        data = encode_modified_utf8(text)
        if len(data) > 0xFFFF:
            raise SerializationError(f"类名/字段名等短 UTF 字符串超过 65535 字节：{text[:40]!r}…")
        self.buf.extend(struct.pack(">H", len(data)))
        self.buf.extend(data)

    def _trace(self, text: str, offset: int | None = None) -> None:
        off = len(self.buf) if offset is None else offset
        self.trace.append(f"{off:04x}: {text}")

    def _write_handle(self, handle: int) -> None:
        off = len(self.buf)
        self._u1(TC_REFERENCE)
        self._u4(handle)
        self._trace(f"TC_REFERENCE 0x{handle:08x}", off)

    # Descriptors --------------------------------------------------------
    def _add_internal_defs(self) -> None:
        # Number (superclass of the numeric wrappers)
        self.defs[("internal", "java.lang.Number")] = JDef(
            ("internal", "java.lang.Number"), "java.lang.Number", NUMBER_SUID,
            SC_SERIALIZABLE, (), None,
        )
        for simple, (uid, code, superclass) in WRAPPER_INFO.items():
            key = ("internal", f"java.lang.{simple}")
            super_key = ("internal", superclass) if superclass else None
            self.defs[key] = JDef(
                key, f"java.lang.{simple}", uid, SC_SERIALIZABLE,
                (JField("value", code),), super_key,
            )
        self.defs[("internal", HASHMAP_CLASS)] = JDef(
            ("internal", HASHMAP_CLASS), HASHMAP_CLASS, HASHMAP_SUID,
            SC_SERIALIZABLE | SC_WRITE_METHOD,
            (JField("loadFactor", "F"), JField("threshold", "I")), None,
        )

    def _array_def(self, signature: str) -> tuple:
        normalized = signature.strip()
        if not normalized.startswith("["):
            raise SerializationError(f"无效的 Java 数组签名：{signature!r}")
        name = normalized.replace("/", ".")
        key = ("array", name)
        if key not in self.defs:
            self.defs[key] = JDef(key, name, compute_array_uid(name), SC_SERIALIZABLE, (), None)
        return key

    def _layer_blocks(self, root_block: ObjectBlock) -> list[ObjectBlock]:
        chain: list[ObjectBlock] = []
        seen: set[str] = set()
        current: ObjectBlock | None = root_block
        while current is not None:
            if current.id in seen:
                raise SerializationError(f"super_class 形成循环：{current.id}")
            seen.add(current.id)
            chain.append(current)
            sup = current.format_specific.get("super_class", "")
            if isinstance(sup, str) and sup.strip() and sup.strip() in self.blocks:
                nxt = self.blocks[sup.strip()]
                if nxt.id == current.id:
                    raise SerializationError(f"块 {current.id} 不能继承自身")
                current = nxt
            else:
                current = None
        chain.reverse()  # superclass first
        return chain

    def _ensure_user_defs(self, root_block: ObjectBlock) -> tuple[list[ObjectBlock], list[tuple]]:
        if root_block.id in self._user_layer_cache:
            return self._user_layer_cache[root_block.id]
        layers = self._layer_blocks(root_block)
        keys: list[tuple] = []
        super_key: tuple | None = None
        for layer in layers:
            fields: list[JField] = []
            names: set[str] = set()
            for prop in layer.properties:
                if prop.name in names:
                    raise SerializationError(f"类 {layer.class_name} 的字段名重复：{prop.name!r}")
                names.add(prop.name)
                fields.append(normalize_field(prop))
            fields.sort(key=lambda f: f.sort_key)
            uid = parse_uid(layer.format_specific.get("serialVersionUID"))
            if uid is None:
                uid = 0
            key = ("user", layer.id)
            self.defs[key] = JDef(key, layer.class_name, uid, SC_SERIALIZABLE, tuple(fields), super_key)
            keys.append(key)
            super_key = key
        self._user_layer_cache[root_block.id] = (layers, keys)
        return layers, keys

    def write_classdesc(self, key: tuple) -> None:
        if key in self.desc_handles:
            self._write_handle(self.desc_handles[key])
            return
        defn = self.defs.get(key)
        if defn is None:
            raise SerializationError(f"内部错误：缺少类描述符 {key!r}")
        off = len(self.buf)
        self._u1(TC_CLASSDESC)
        handle = self._alloc()
        self.desc_handles[key] = handle
        self.trace.append(
            f"{off:04x}: TC_CLASSDESC {defn.name} uid=0x{defn.uid & 0xFFFFFFFFFFFFFFFF:016x} "
            f"flags=0x{defn.flags:02x} fields={len(defn.fields)} handle=0x{handle:08x}"
        )
        self._mutf(defn.name)
        self._u8(defn.uid)
        self._u1(defn.flags)
        self._u2(len(defn.fields))
        for field in defn.fields:
            self._u1(ord(field.code))
            self._mutf(field.name)
            if not field.is_primitive:
                assert field.signature is not None
                self.write_raw_string(field.signature, trace_prefix=f"  field {field.name} type")
        self._u1(TC_ENDBLOCKDATA)
        if defn.super_key is None:
            self._u1(TC_NULL)
        else:
            self.write_classdesc(defn.super_key)

    # Strings ------------------------------------------------------------
    def write_raw_string(self, text: str, trace_prefix: str = "TC_STRING") -> None:
        data = encode_modified_utf8(text)
        off = len(self.buf)
        handle = self._alloc()
        if len(data) <= 0xFFFF:
            self._u1(TC_STRING)
            self._u2(len(data))
            self.buf.extend(data)
            self._trace(f'TC_STRING handle=0x{handle:08x} "{_short(text)}" ({trace_prefix})', off)
        else:
            self._u1(TC_LONGSTRING)
            self._u8(len(data))
            self.buf.extend(data)
            self._trace(f'TC_LONGSTRING handle=0x{handle:08x} len={len(data)} ("{_short(text)}")', off)

    # References / objects ----------------------------------------------
    def write_block_ref(self, target: str) -> None:
        if target not in self.blocks:
            raise SerializationError(f"引用了不存在的 Java 块：{target!r}")
        if target in self.block_handles:
            self._write_handle(self.block_handles[target])
        else:
            self.write_object_block(target)

    def write_object_block(self, block_id: str) -> None:
        block = self.blocks.get(block_id)
        if block is None:
            raise SerializationError(f"块不存在：{block_id!r}")
        layers, keys = self._ensure_user_defs(block)
        off = len(self.buf)
        self._u1(TC_OBJECT)
        self._trace(f"TC_OBJECT block={block_id} class={block.class_name}", off)
        self.write_classdesc(keys[-1])
        handle = self._alloc()
        self.block_handles[block_id] = handle
        self._trace(f"  object handle=0x{handle:08x} (block {block_id})")
        for layer, key in zip(layers, keys):
            self._write_layer_classdata(layer, self.defs[key])

    def _write_layer_classdata(self, layer: ObjectBlock, defn: JDef) -> None:
        by_name = {p.name: p for p in layer.properties}
        prim_fields = [f for f in defn.fields if f.is_primitive]
        obj_fields = [f for f in defn.fields if not f.is_primitive]
        for field in prim_fields:
            prop = by_name.get(field.name)
            if prop is None:
                raise SerializationError(f"类 {layer.class_name} 缺少字段 {field.name!r}")
            value = coerce_primitive(field.code, prop.value.value, f"{layer.class_name}.{field.name}")
            self._write_primitive_bytes(field.code, value)
        for field in obj_fields:
            prop = by_name.get(field.name)
            if prop is None:
                raise SerializationError(f"类 {layer.class_name} 缺少字段 {field.name!r}")
            assert field.signature is not None
            self._trace(f"  object field {layer.class_name}.{field.name} : {field.signature}")
            self.write_typed_value(prop.value, field.signature)

    def _write_primitive_bytes(self, code: str, value: Any) -> None:
        if code == "B":
            self.buf.extend(struct.pack(">b", value))
        elif code == "C":
            self._u2(int(value))
        elif code == "D":
            self.buf.extend(struct.pack(">d", value))
        elif code == "F":
            try:
                self.buf.extend(struct.pack(">f", value))
            except OverflowError as exc:
                raise SerializationError("float 值超出 32 位范围") from exc
        elif code == "I":
            self.buf.extend(struct.pack(">i", value))
        elif code == "J":
            self.buf.extend(struct.pack(">q", value))
        elif code == "S":
            self.buf.extend(struct.pack(">h", value))
        elif code == "Z":
            self._u1(1 if value else 0)
        else:  # pragma: no cover
            raise SerializationError(f"未知基本类型 {code}")

    # Typed values -------------------------------------------------------
    def write_typed_value(self, node: ValueNode, signature: str) -> None:
        vt = node.value_type()
        if vt == "null":
            self._u1(TC_NULL)
            return
        if vt == "object_ref":
            self.write_block_ref(str(node.value))
            return
        if vt == "map":
            self.write_hashmap(node.value)
            return
        if vt == "array":
            arr_sig = signature if signature.startswith("[") else infer_signature(node)
            self.write_array(arr_sig, node.value)
            return
        if vt == "bytes":
            self.write_array("[B", node.value)
            return
        if vt == "string":
            self.write_raw_string(str(node.value), f"field { _short(signature) }")
            return
        if vt == "bool":
            self.write_boxed("Boolean", bool(node.value))
            return
        if vt == "int":
            kind = WRAPPER_BY_SIGNATURE.get(signature)
            if kind not in ("Byte", "Short", "Integer", "Long"):
                kind = "Integer"
            self.write_boxed(kind, node.value)
            return
        if vt == "float":
            kind = WRAPPER_BY_SIGNATURE.get(signature)
            if kind not in ("Float", "Double"):
                kind = "Double"
            self.write_boxed(kind, node.value)
            return
        raise SerializationError(f"无法序列化 Java 值类型 {vt!r}")

    def write_boxed(self, simple_name: str, value: Any) -> None:
        key = ("internal", f"java.lang.{simple_name}")
        defn = self.defs.get(key)
        if defn is None:
            raise SerializationError(f"未知包装类型：{simple_name}")
        off = len(self.buf)
        self._u1(TC_OBJECT)
        self._trace(f"TC_OBJECT boxed java.lang.{simple_name}", off)
        self.write_classdesc(key)
        handle = self._alloc()
        self._trace(f"  object handle=0x{handle:08x} ({simple_name})")
        chain: list[JDef] = []
        cur: JDef | None = defn
        while cur is not None:
            chain.append(cur)
            cur = self.defs.get(cur.super_key) if cur.super_key else None
        for layer_def in reversed(chain):
            for field in layer_def.fields:
                coerced = coerce_primitive(field.code, value, f"{defn.name}.{field.name}")
                self._write_primitive_bytes(field.code, coerced)

    def write_array(self, signature: str, items: Any) -> None:
        self._trace(f"TC_ARRAY {signature} len={len(items) if hasattr(items, '__len__') else '?'}")
        key = self._array_def(signature)
        off = len(self.buf)
        self._u1(TC_ARRAY)
        self.write_classdesc(key)
        handle = self._alloc()
        self._trace(f"  array handle=0x{handle:08x} name={self.defs[key].name}", off)
        comp = signature[1] if len(signature) > 1 else ""
        if comp in "BCDFIJSZ":
            if comp == "B":
                raw = _to_byte_items(items)
                self._u4(len(raw))
                self.buf.extend(raw)
                return
            values = _to_sequence(items)
            self._u4(len(values))
            for item in values:
                coerced = coerce_primitive(comp, item, f"{signature} 元素")
                self._write_primitive_bytes(comp, coerced)
            return
        if comp in ("L", "["):
            values = _to_sequence(items)
            self._u4(len(values))
            comp_sig = signature[1:]
            for item in values:
                self._write_array_element(item, comp_sig)
            return
        raise SerializationError(f"无效的 Java 数组签名：{signature!r}")

    def _write_array_element(self, item: Any, comp_sig: str) -> None:
        if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
            self.write_block_ref(str(item["__ref__"]))
            return
        if item is None:
            self._u1(TC_NULL)
            return
        if comp_sig.startswith("["):
            if isinstance(item, (bytes, bytearray)):
                self.write_array(comp_sig, bytes(item) if comp_sig == "[B" else item)
            elif isinstance(item, (list, tuple)):
                self.write_array(comp_sig, item)
            else:
                raise SerializationError(f"数组元素与类型 {comp_sig} 不匹配")
            return
        node = raw_item_to_node(item)
        self.write_typed_value(node, comp_sig)

    def write_hashmap(self, items: Any) -> None:
        if not isinstance(items, dict):
            raise SerializationError("Java map 值必须是 JSON 对象")
        size = len(items)
        capacity = 16
        while int(capacity * 0.75) < size:
            capacity *= 2
        threshold = int(capacity * 0.75)
        key = ("internal", HASHMAP_CLASS)
        off = len(self.buf)
        self._u1(TC_OBJECT)
        self._trace(f"TC_OBJECT {HASHMAP_CLASS} entries={size}", off)
        self.write_classdesc(key)
        handle = self._alloc()
        self._trace(f"  object handle=0x{handle:08x} ({HASHMAP_CLASS})")
        # default fields (primitive, sorted by name: loadFactor, threshold)
        self._write_primitive_bytes("F", 0.75)
        self._write_primitive_bytes("I", threshold)
        # custom writeObject block data: capacity, size
        self._u1(TC_BLOCKDATA)
        self._u1(8)
        self._u4(capacity)
        self._u4(size)
        self._trace(f"  TC_BLOCKDATA capacity={capacity} size={size} threshold={threshold}")
        for k, v in items.items():
            self.write_dynamic(k)
            self.write_dynamic(v)
        self._u1(TC_ENDBLOCKDATA)

    def write_dynamic(self, item: Any) -> None:
        if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
            self.write_block_ref(str(item["__ref__"]))
            return
        if item is None:
            self._u1(TC_NULL)
            return
        if isinstance(item, bool):
            self.write_boxed("Boolean", item)
        elif isinstance(item, int):
            if -(2**31) <= item <= 2**31 - 1:
                self.write_boxed("Integer", item)
            elif -(2**63) <= item <= 2**63 - 1:
                self.write_boxed("Long", item)
            else:
                raise SerializationError("Java 整数超出 64 位范围")
        elif isinstance(item, float):
            self.write_boxed("Double", item)
        elif isinstance(item, str):
            self.write_raw_string(item)
        elif isinstance(item, (bytes, bytearray)):
            self.write_array("[B", bytes(item))
        else:
            raise SerializationError("Java map 的动态值只支持字符串、数字、布尔、bytes、null 和 {\"__ref__\": \"objN\"}")


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class JavaBuilder(FormatBuilder):
    format_id = "java"
    display_name = "Java Serialization"
    file_extension = ".ser"
    text_output = False

    def __init__(self) -> None:
        self.last_error = ""
        self._last_data: bytes | None = None
        self._last_trace: str | None = None

    # Validation ---------------------------------------------------------
    def _custom_reason(self, block: ObjectBlock) -> str | None:
        if block.format_specific.get("custom_serialization") or block.format_specific.get("write_object"):
            return "块标记了自定义 writeObject/readObject 行为"
        name = block.class_name.strip()
        for known in CUSTOM_SERIALIZATION_CLASSES:
            if known.endswith(".*"):
                if name.startswith(known[:-1]):
                    return f"{name} 属于自定义序列化类"
            elif name == known:
                return f"{name} 使用自定义 writeObject/writeReplace"
        return None

    def _class_chain(self, block: ObjectBlock) -> list[ObjectBlock]:
        by_id = self.blocks_for_validation
        chain: list[ObjectBlock] = []
        seen: set[str] = set()
        cur: ObjectBlock | None = block
        while cur is not None:
            if cur.id in seen:
                raise SerializationError(f"super_class 形成循环：{cur.id}")
            seen.add(cur.id)
            chain.append(cur)
            sup = cur.format_specific.get("super_class", "")
            if isinstance(sup, str) and sup.strip() and sup.strip() in by_id:
                cur = by_id[sup.strip()]
                if cur.id == block.id and len(chain) > 1:
                    # direct/self cycle
                    pass
            else:
                cur = None
        return chain

    def errors(self, graph: ObjectGraph) -> list[str]:
        errs: list[str] = []
        self.blocks_for_validation = {b.id: b for b in graph.blocks}
        valid_ids = set(self.blocks_for_validation)
        for block in graph.blocks:
            if not block.class_name.strip():
                errs.append(f"块 {block.id} 缺少 Java 类名。")
            reason = self._custom_reason(block)
            if reason:
                errs.append(f"块 {block.id}（{block.class_name}）：{reason}，建议使用 ysoserial 生成。")
            sup = block.format_specific.get("super_class", "")
            if isinstance(sup, str):
                sup = sup.strip()
                if sup == block.id:
                    errs.append(f"块 {block.id} 的 super_class 不能指向自身。")
                elif sup and sup not in valid_ids and sup != "java.lang.Object":
                    # Non-block parent: warning only, as documented.
                    pass
            uid_raw = block.format_specific.get("serialVersionUID")
            if _uid_supplied(uid_raw) and parse_uid(uid_raw) is None:
                errs.append(f"块 {block.id} 的 serialVersionUID 不是有效的 64 位整数：{uid_raw!r}。")
            seen_fields: set[str] = set()
            for prop in block.properties:
                if not prop.name.strip():
                    errs.append(f"块 {block.id} 存在空字段名。")
                    continue
                if prop.name in seen_fields:
                    errs.append(f"块 {block.id} 的字段名重复：{prop.name!r}。")
                seen_fields.add(prop.name)
                try:
                    field = normalize_field(prop)
                except SerializationError as exc:
                    errs.append(f"块 {block.id}：{exc}")
                    continue
                if field.is_primitive:
                    try:
                        coerce_primitive(field.code, prop.value.value, f"{block.id}.{prop.name}")
                    except SerializationError as exc:
                        errs.append(str(exc))
                else:
                    errs.extend(self._value_errors(block, prop, field))
        # cycle check on all super chains
        for block in graph.blocks:
            try:
                self._class_chain(block)
            except SerializationError as exc:
                errs.append(str(exc))
        # validate map/list dynamic values
        for block in graph.blocks:
            for prop in block.properties:
                errs.extend(self._nested_errors(block, prop))
        return _dedupe(errs)

    def _value_errors(self, block: ObjectBlock, prop: Property, field: JField) -> list[str]:
        node = prop.value
        vt = node.value_type()
        label = f"块 {block.id} 字段 {prop.name}"
        errs: list[str] = []
        if field.code == "[" and not (field.signature or "").startswith("["):
            errs.append(f"{label} 的数组签名无效：{field.signature!r}")
        if vt == "object_ref":
            if not isinstance(node.value, str) or node.value not in self.blocks_for_validation:
                errs.append(f"{label} 引用了不存在的块 {node.value!r}")
        elif vt == "array":
            sig = field.signature or ""
            if not sig.startswith("["):
                errs.append(f"{label} 是 array 值，但字段签名不是数组：{sig!r}")
            elif isinstance(node.value, list):
                comp = sig[1] if len(sig) > 1 else ""
                if comp in "BCDFIJSZ":
                    for i, item in enumerate(node.value):
                        try:
                            coerce_primitive(comp, _byte_if_needed(comp, item), f"{label}[{i}]")
                        except SerializationError as exc:
                            errs.append(str(exc))
                else:
                    for i, item in enumerate(node.value):
                        try:
                            self._array_item_error(item, sig[1:], f"{label}[{i}]")
                        except SerializationError as exc:
                            errs.append(str(exc))
            else:
                errs.append(f"{label} 的 array 值必须是 JSON 数组")
        elif vt == "map":
            errs.extend(self._dynamic_errors(node.value, label))
        return errs

    def _array_item_error(self, item: Any, comp_sig: str, label: str) -> None:
        if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
            target = str(item["__ref__"])
            if target not in self.blocks_for_validation:
                raise SerializationError(f"{label} 引用了不存在的块 {target!r}")
            return
        if item is None:
            return
        if comp_sig.startswith("["):
            if isinstance(item, (list, tuple, bytes, bytearray)):
                return
            raise SerializationError(f"{label} 与数组类型 {comp_sig} 不匹配")
        # Objects and strings/boxes are serializable in object arrays.
        if isinstance(item, (dict,)):
            raise SerializationError(f"{label} 不支持嵌套 JSON 对象")

    def _dynamic_errors(self, value: Any, label: str) -> list[str]:
        errs: list[str] = []
        if not isinstance(value, dict):
            return [f"{label} 的 map 值必须是 JSON 对象"]
        for key in value:
            if not isinstance(key, (str, int, float)) and key is not None:
                errs.append(f"{label} 的 map 键类型不受支持：{type(key).__name__}")
        for item in value.values():
            errs.extend(self._dynamic_item_errors(item, label))
        return errs

    def _dynamic_item_errors(self, item: Any, label: str) -> list[str]:
        if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
            target = str(item["__ref__"])
            if target not in self.blocks_for_validation:
                return [f"{label} 引用了不存在的块 {target!r}"]
            return []
        if item is None or isinstance(item, (str, bool, int, float, bytes, bytearray)):
            return []
        return [f"{label} 的 map 值包含不支持的类型；请使用标量、bytes 或 {{\"__ref__\": \"objN\"}}。"]

    def _nested_errors(self, block: ObjectBlock, prop: Property) -> list[str]:
        # Already covered above; kept as a hook for future format checks.
        return []

    def validate(self, graph: ObjectGraph) -> list[str]:
        warnings: list[str] = []
        self.blocks_for_validation = {b.id: b for b in graph.blocks}
        valid_ids = set(self.blocks_for_validation)
        for block in graph.blocks:
            uid_raw = block.format_specific.get("serialVersionUID")
            if not _uid_supplied(uid_raw):
                warnings.append(
                    f"块 {block.id}（{block.class_name}）未填写 serialVersionUID：将使用 0；目标类可能声明了固定 UID，需确认后填入。"
                )
            sup = block.format_specific.get("super_class", "")
            if isinstance(sup, str):
                sup = sup.strip()
                if sup and sup not in valid_ids and sup != "java.lang.Object":
                    warnings.append(
                        f"块 {block.id}（{block.class_name}）声明了父类 {sup!r}，但对象图中没有对应父类块；"
                        "若该父类可序列化，生成的流会缺少父类类描述符。请添加父类块并将 super_class 指向其 id。"
                    )
            reason = self._custom_reason(block)
            if reason:
                warnings.append(f"块 {block.id}：{reason}；本工具不会生成该类的自定义写方法数据。")
            for prop in block.properties:
                warnings.extend(self._field_warnings(block, prop))
        warnings.extend(self.placeholder_warnings(graph))
        # unreachable blocks (superclass definition blocks count as reachable)
        if valid_ids:
            reachable = reachable_ids(graph, include_superclasses=True)
            for block in graph.blocks:
                if block.id not in reachable:
                    warnings.append(f"块 {block.id} 未被根对象引用，不会出现在生成的 Java 流中。")
        return _dedupe(warnings)

    def _field_warnings(self, block: ObjectBlock, prop: Property) -> list[str]:
        node = prop.value
        vt = node.value_type()
        label = f"块 {block.id} 字段 {prop.name}"
        warnings: list[str] = []
        try:
            field = normalize_field(prop)
        except SerializationError:
            return warnings
        if field.is_primitive:
            expected = {
                "Z": "bool", "C": "string 或 int", "D": "float/int", "F": "float/int",
                "B": "int", "S": "int", "I": "int", "J": "int",
            }[field.code]
            try:
                coerce_primitive(field.code, node.value, label)
            except SerializationError:
                warnings.append(f"{label}：字段类型 {field.code} 需要 {expected}，当前值为 {vt}。")
            return warnings
        sig = field.signature or ""
        if vt == "string":
            if sig not in ("Ljava/lang/String;", "Ljava/lang/Object;", "Ljava/lang/CharSequence;", "Ljava/io/Serializable;", "Ljava/lang/Comparable;"):
                warnings.append(f"{label}：声明类型 {sig} 与字符串值可能不匹配，反序列化时可能类型转换失败。")
        elif vt == "int":
            if sig not in ("Ljava/lang/Integer;", "Ljava/lang/Long;", "Ljava/lang/Short;", "Ljava/lang/Byte;", "Ljava/lang/Number;", "Ljava/lang/Object;", "Ljava/io/Serializable;", "Ljava/lang/Comparable;"):
                warnings.append(f"{label}：声明类型 {sig} 与整数值可能不匹配（将按 {WRAPPER_BY_SIGNATURE.get(sig, 'Integer')} 处理）。")
        elif vt == "float":
            if sig not in ("Ljava/lang/Float;", "Ljava/lang/Double;", "Ljava/lang/Number;", "Ljava/lang/Object;", "Ljava/io/Serializable;", "Ljava/lang/Comparable;"):
                warnings.append(f"{label}：声明类型 {sig} 与浮点值可能不匹配。")
        elif vt == "bool":
            if sig not in ("Ljava/lang/Boolean;", "Ljava/lang/Object;", "Ljava/io/Serializable;", "Ljava/lang/Comparable;"):
                warnings.append(f"{label}：声明类型 {sig} 与布尔值可能不匹配。")
        elif vt == "bytes":
            if sig not in ("[B", "Ljava/lang/Object;", "Ljava/io/Serializable;", "Ljava/lang/Cloneable;"):
                warnings.append(f"{label}：声明类型 {sig} 与 bytes 值（byte[]）可能不匹配。")
        elif vt == "array":
            if not sig.startswith("["):
                warnings.append(f"{label}：字段类型为 {sig}，但值是数组。")
        elif vt == "map":
            if sig not in ("Ljava/util/Map;", "Ljava/util/HashMap;", "Ljava/util/AbstractMap;", "Ljava/lang/Object;", "Ljava/io/Serializable;"):
                warnings.append(f"{label}：声明类型 {sig} 与 map 值（HashMap）可能不匹配。")
        return warnings

    def generate(self, graph: ObjectGraph) -> bytes:
        errs = structural_errors(graph) + self.errors(graph)
        if errs:
            raise SerializationError("；".join(errs))
        writer = _JavaWriter(graph)
        writer._add_internal_defs()
        writer.write_object_block(graph.root_id)
        data = bytes(writer.buf)
        self._last_data = data
        self._last_trace = "\n".join(writer.trace)
        return data

    def preview_text(self, data: bytes) -> str:
        if self._last_data == data and self._last_trace:
            return self._last_trace
        return hexdump(data)

    def text_view(self, data: bytes) -> str:
        return self.preview_text(data)

    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        self.last_error = ""
        if len(data) < 4 or data[:4] != b"\xac\xed\x00\x05":
            self.last_error = "不是 Java 序列化流（缺少 AC ED 00 05 头）。"
            return None
        try:
            # Use the unmarshaller class directly; do not call convenience load helpers.
            from javaobj.v1 import JavaObjectUnmarshaller

            stream = io.BytesIO(data)
            obj = JavaObjectUnmarshaller(stream).readObject()
            if stream.tell() != len(data):
                raise ValueError(f"流在偏移 {stream.tell()} 处结束后仍有 {len(data) - stream.tell()} 字节")
            from javaobj.v1.beans import JavaObject

            if not isinstance(obj, JavaObject):
                raise ValueError("根对象不是 Java 对象实例（可能是数组/字符串/Class），无法映射为对象块。")
            return _graph_from_java_object(obj)
        except Exception as exc:  # javaobj raises several exception types
            self.last_error = f"Java 流解析失败：{exc}"
            return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _short(text: str, limit: int = 32) -> str:
    text = text.replace("\x00", "\\0").replace("\n", "\\n").replace("\r", "\\r")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _to_byte_items(items: Any) -> bytes:
    if isinstance(items, (bytes, bytearray)):
        return bytes(items)
    values = _to_sequence(items)
    out = bytearray()
    for item in values:
        if isinstance(item, bool) or not isinstance(item, int) or not (-128 <= item <= 255):
            raise SerializationError("byte[] 元素必须是 -128..255 的整数")
        out.append(item & 0xFF)
    return bytes(out)


def _to_sequence(items: Any) -> list[Any]:
    if isinstance(items, (bytes, bytearray)):
        return list(items)
    if isinstance(items, str):
        return list(items)
    if isinstance(items, (list, tuple)):
        return list(items)
    raise SerializationError("数组值必须是列表")


def _byte_if_needed(code: str, item: Any) -> Any:
    if code == "B" and isinstance(item, int) and not isinstance(item, bool) and 128 <= item <= 255:
        return item - 256
    return item


def raw_item_to_node(item: Any) -> ValueNode:
    if item is None:
        return ValueNode(kind="null", value=None, type_tag="null")
    if isinstance(item, bool):
        return ValueNode(kind="literal", value=item, type_tag="bool")
    if isinstance(item, int):
        return ValueNode(kind="literal", value=item, type_tag="int")
    if isinstance(item, float):
        return ValueNode(kind="literal", value=item, type_tag="float")
    if isinstance(item, str):
        return ValueNode(kind="literal", value=item, type_tag="string")
    if isinstance(item, (bytes, bytearray)):
        return ValueNode(kind="bytes", value=bytes(item), type_tag="bytes")
    if isinstance(item, list):
        return ValueNode(kind="array", value=item, type_tag="array")
    if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
        return ValueNode(kind="object_ref", value=str(item["__ref__"]), type_tag="object_ref")
    raise SerializationError("数组元素类型不受支持")


# ---------------------------------------------------------------------------
# javaobj-py3 -> ObjectGraph conversion
# ---------------------------------------------------------------------------

def _graph_from_java_object(root_obj: Any) -> ObjectGraph:
    from javaobj.v1.beans import JavaArray, JavaByteArray, JavaObject

    blocks: list[ObjectBlock] = []
    by_identity: dict[int, str] = {}
    counter = 0

    def new_id() -> str:
        nonlocal counter
        counter += 1
        return f"obj{counter}"

    def convert_object(obj: Any) -> str:
        existing = by_identity.get(id(obj))
        if existing is not None:
            return existing
        block_id = new_id()
        by_identity[id(obj)] = block_id
        desc_chain: list[Any] = []
        desc = getattr(obj, "classdesc", None)
        while desc is not None:
            desc_chain.append(desc)
            desc = getattr(desc, "superclass", None)
        current_block_id = block_id
        # most-derived first, then each serializable superclass as its own block
        for idx, classdesc in enumerate(desc_chain):
            if idx == 0:
                target_id = block_id
                target_block = ObjectBlock(id=block_id, class_name=_safe_name(getattr(classdesc, "name", "")), properties=[])
                blocks.append(target_block)
            else:
                target_id = new_id()
                target_block = ObjectBlock(id=target_id, class_name=_safe_name(getattr(classdesc, "name", "")), properties=[])
                blocks.append(target_block)
                prev_block = next(b for b in blocks if b.id == current_block_id)
                prev_block.format_specific["super_class"] = target_id
                current_block_id = target_id
            uid = getattr(classdesc, "serialVersionUID", 0)
            target_block.format_specific.update({"serialVersionUID": str(uid), "super_class": ""})
            names = list(getattr(classdesc, "fields_names", []) or [])
            types = list(getattr(classdesc, "fields_types", []) or [])
            for fname, ftype in zip(names, types):
                if not hasattr(obj, fname):
                    continue
                fval = getattr(obj, fname)
                code, signature = _javaobj_field_type(ftype)
                prop = Property(name=str(fname), value=_node_from_javaobj_value(fval, code, signature, convert_object, new_id_unused=new_id))
                target_block.properties.append(prop)
            if idx == 0:
                current_block_id = block_id
        return block_id

    root_id = convert_object(root_obj)
    # Remove helper ids that were allocated for nested objects and never turned into blocks is impossible:
    # every new_id() is consumed by a block above. Re-number if needed is unnecessary.
    return ObjectGraph(blocks=blocks, root_id=root_id, format="java", format_version="5")


def _safe_name(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


def _javaobj_field_type(ftype: Any) -> tuple[str, str]:
    """Extract (type code, signature) from a javaobj field type."""
    if ftype is None:
        return "L", "Ljava/lang/Object;"
    # javaobj stores primitive types as TypeCode enums and object signatures as JavaString/str.
    if isinstance(ftype, str) or type(ftype).__name__ in ("JavaString", "str"):
        sig = str(ftype)
        if sig and sig[0] in OBJECT_CODES:
            return sig[0], sig
    name = getattr(ftype, "name", "")
    # TypeCode enum member names are like TYPE_INT / TYPE_OBJECT.
    mapping = {
        "TYPE_BYTE": "B", "TYPE_CHAR": "C", "TYPE_DOUBLE": "D", "TYPE_FLOAT": "F",
        "TYPE_INT": "I", "TYPE_LONG": "J", "TYPE_SHORT": "S", "TYPE_BOOLEAN": "Z",
    }
    if name in mapping:
        return mapping[name], ""
    value = getattr(ftype, "value", None)
    if isinstance(value, int):
        ch = chr(value)
        if ch in PRIMITIVE_CODES:
            return ch, ""
    try:
        ch = str(ftype)
        if len(ch) == 1 and ch in PRIMITIVE_CODES:
            return ch, ""
        if ch.startswith("L") or ch.startswith("["):
            return ch[0], ch
    except Exception:
        pass
    return "L", "Ljava/lang/Object;"


def _node_from_javaobj_value(value: Any, code: str, signature: str, convert_object: Any, new_id_unused: Any = None) -> ValueNode:
    from javaobj.v1.beans import JavaArray, JavaByteArray, JavaClass, JavaEnum, JavaObject

    if value is None:
        return ValueNode(kind="null", value=None, type_tag="null", java_type=code, java_signature=signature)
    if isinstance(value, (JavaByteArray, bytes, bytearray)):
        return ValueNode(kind="bytes", value=bytes(value), type_tag="bytes", java_type=code or "[", java_signature=signature or "[B")
    if code in PRIMITIVE_CODES:
        if code == "Z":
            return ValueNode(kind="literal", value=bool(value), type_tag="bool", java_type="Z")
        if code in ("D", "F"):
            return ValueNode(kind="literal", value=float(value), type_tag="float", java_type=code)
        if code == "C":
            if isinstance(value, int):
                char = chr(value) if 0 <= value <= 0xFFFF else str(value)
            else:
                char = str(value)
            return ValueNode(kind="literal", value=char, type_tag="string", java_type="C")
        return ValueNode(kind="literal", value=int(value), type_tag="int", java_type=code)
    if isinstance(value, JavaEnum):
        return ValueNode(kind="literal", value=str(getattr(value, "constant", "")), type_tag="string", java_type=code, java_signature=signature)
    if isinstance(value, JavaClass):
        return ValueNode(kind="literal", value=str(getattr(value, "name", "")), type_tag="string", java_type=code, java_signature=signature)
    if isinstance(value, JavaArray):
        if getattr(value, "classdesc", None) is not None and getattr(value.classdesc, "name", "") == "[B":
            return ValueNode(kind="bytes", value=bytes(value), type_tag="bytes", java_type=code, java_signature=signature)
        items = [_nested_javaobj_item(item, convert_object) for item in value]
        return ValueNode(kind="array", value=items, type_tag="array", java_type=code, java_signature=signature)
    if isinstance(value, JavaObject):
        target = convert_object(value)
        return ValueNode(kind="object_ref", value=target, type_tag="object_ref", java_type=code, java_signature=signature)
    if isinstance(value, str) or type(value).__name__ in ("JavaString", "str"):
        return ValueNode(kind="literal", value=str(value), type_tag="string", java_type=code, java_signature=signature)
    if isinstance(value, bool):
        return ValueNode(kind="literal", value=bool(value), type_tag="bool", java_type=code, java_signature=signature)
    if isinstance(value, int):
        return ValueNode(kind="literal", value=int(value), type_tag="int", java_type=code, java_signature=signature)
    if isinstance(value, float):
        return ValueNode(kind="literal", value=float(value), type_tag="float", java_type=code, java_signature=signature)
    if isinstance(value, list):
        return ValueNode(kind="array", value=list(value), type_tag="array", java_type=code, java_signature=signature)
    return ValueNode(kind="literal", value=str(value), type_tag="string", java_type=code, java_signature=signature)


def _nested_javaobj_item(item: Any, convert_object: Any) -> Any:
    from javaobj.v1.beans import JavaArray, JavaByteArray, JavaEnum, JavaObject

    if item is None:
        return None
    if isinstance(item, (JavaByteArray, bytes, bytearray)):
        return bytes(item).decode("latin-1")
    if isinstance(item, JavaObject) and not isinstance(item, (JavaArray, JavaEnum)):
        return {"__ref__": convert_object(item)}
    if isinstance(item, JavaArray):
        return [_nested_javaobj_item(sub, convert_object) for sub in item]
    if isinstance(item, JavaEnum):
        return str(getattr(item, "constant", ""))
    if isinstance(item, str):
        return str(item)
    if isinstance(item, bool):
        return bool(item)
    if isinstance(item, (int, float)):
        return item
    return str(item)
