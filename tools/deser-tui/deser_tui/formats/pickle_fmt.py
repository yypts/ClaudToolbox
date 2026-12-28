"""Python pickle payload builder (REDUCE and opcode-assembly modes).

Only pickletools is used for inspection/validation.  The module never calls a
pickle deserialization function and never imports the stdlib pickle module.
"""

from __future__ import annotations

import ast
import codecs
import io
import math
import re
import pickletools
import struct
from typing import Any

from deser_tui.core.encoding import hexdump
from deser_tui.core.graph import ObjectBlock, ObjectGraph, Property, ValueNode
from deser_tui.core.validator import structural_errors
from deser_tui.formats.base import FormatBuilder, SerializationError

PROTOCOLS = (0, 1, 2, 3, 4, 5)
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")

_OPCODE_BY_NAME = {op.name: op for op in pickletools.opcodes}


class PickleAsmError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Emitters
# ---------------------------------------------------------------------------

def _repr_pickle_string(value: str) -> bytes:
    """Protocol-0 STRING for ASCII, UNICODE (V) for non-ASCII strings."""
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        return b"V" + value.encode("raw-unicode-escape") + b"\n"
    return b"S" + repr(value).encode("ascii") + b"\n"


def _int_to_long1(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    length = max(1, (value.bit_length() + 8) // 8)
    while True:
        try:
            raw = value.to_bytes(length, "little", signed=True)
            break
        except OverflowError:
            length += 1
    return bytes([len(raw)]) + raw


def _pack_len4(n: int) -> bytes:
    if n > 0xFFFFFFFF:
        raise SerializationError("pickle 长度超过 32 位")
    return struct.pack("<I", n)


class _Emitter:
    def __init__(self, protocol: int) -> None:
        self.protocol = protocol
        self.buf = bytearray()

    def emit(self, data: bytes) -> None:
        self.buf.extend(data)

    # Callables ---------------------------------------------------------
    def global_callable(self, module: str, name: str) -> None:
        if self.protocol >= 4:
            self.string(module)
            self.string(name)
            self.emit(b"\x93")  # STACK_GLOBAL
        else:
            self.emit(b"c" + module.encode("utf-8") + b"\n" + name.encode("utf-8") + b"\n")

    # Scalar values -----------------------------------------------------
    def string(self, value: str) -> None:
        if self.protocol == 0:
            self.emit(_repr_pickle_string(value))
            return
        raw = value.encode("utf-8")
        if self.protocol >= 4 and len(raw) < 256:
            self.emit(b"\x8c" + bytes([len(raw)]) + raw)
        else:
            self.emit(b"X" + _pack_len4(len(raw)) + raw)

    def integer(self, value: int) -> None:
        if isinstance(value, bool):
            self.boolean(value)
            return
        p = self.protocol
        if p == 0:
            self.emit(b"I" + str(value).encode("ascii") + b"\n")
            return
        if 0 <= value <= 0xFF:
            self.emit(b"K" + bytes([value]))
        elif 0 <= value <= 0xFFFF:
            self.emit(b"M" + struct.pack("<H", value))
        elif -(2**31) <= value <= 2**31 - 1:
            self.emit(b"J" + struct.pack("<i", value))
        elif p >= 2:
            self.emit(b"\x8a" + _int_to_long1(value))
        else:
            self.emit(b"I" + str(value).encode("ascii") + b"\n")

    def boolean(self, value: bool) -> None:
        if self.protocol == 0:
            self.emit(b"I01\n" if value else b"I00\n")
        elif self.protocol == 1:
            self.emit(b"I01\n" if value else b"I00\n")
        else:
            self.emit(b"\x88" if value else b"\x89")

    def floating(self, value: float) -> None:
        if self.protocol == 0:
            if math.isnan(value):
                text = "nan"
            elif math.isinf(value):
                text = "inf" if value > 0 else "-inf"
            else:
                text = repr(float(value))
            self.emit(b"F" + text.encode("ascii") + b"\n")
        else:
            self.emit(b"G" + struct.pack(">d", float(value)))

    def none(self) -> None:
        self.emit(b"N")

    def empty_tuple(self) -> None:
        if self.protocol == 0:
            self.emit(b"(t")
        else:
            self.emit(b")")

    def tuple_from(self, items: list[Any]) -> None:
        n = len(items)
        if n == 0:
            self.empty_tuple()
            return
        if self.protocol >= 2 and n <= 3:
            for item in items:
                self.value(item)
            self.emit({1: b"\x85", 2: b"\x86", 3: b"\x87"}[n])
            return
        self.emit(b"(")
        for item in items:
            self.value(item)
        self.emit(b"t")

    def list_from(self, items: list[Any]) -> None:
        if self.protocol == 0:
            self.emit(b"(")
            for item in items:
                self.value(item)
            self.emit(b"l")
            return
        self.emit(b"]")  # EMPTY_LIST
        if not items:
            return
        self.emit(b"(")
        for item in items:
            self.value(item)
        self.emit(b"e")  # APPENDS

    def dict_from(self, items: dict[Any, Any]) -> None:
        if self.protocol == 0:
            self.emit(b"(")
            for key, value in items.items():
                self.value(key)
                self.value(value)
            self.emit(b"d")
            return
        self.emit(b"}")
        if not items:
            return
        self.emit(b"(")
        for key, value in items.items():
            self.value(key)
            self.value(value)
        self.emit(b"u")  # SETITEMS

    def bytes_value(self, value: bytes) -> None:
        if self.protocol < 3:
            raise SerializationError("bytes 值需要 pickle 协议 3 或更高；请提高协议版本或改用字符串/整数参数。")
        if self.protocol >= 4 and len(value) < 256:
            self.emit(b"C" + bytes([len(value)]) + value)
        elif len(value) <= 0xFFFFFFFF:
            self.emit(b"B" + _pack_len4(len(value)) + value)
        else:
            self.emit(b"\x8e" + struct.pack("<Q", len(value)) + value)

    def value(self, item: Any) -> None:
        if item is None:
            self.none()
        elif isinstance(item, bool):
            self.boolean(item)
        elif isinstance(item, int):
            self.integer(item)
        elif isinstance(item, float):
            self.floating(item)
        elif isinstance(item, str):
            self.string(item)
        elif isinstance(item, (bytes, bytearray)):
            self.bytes_value(bytes(item))
        elif isinstance(item, (list, tuple)):
            if isinstance(item, tuple):
                self.tuple_from(list(item))
            else:
                self.list_from(item)
        elif isinstance(item, dict):
            self.dict_from(item)
        else:
            raise SerializationError(f"pickle 参数不支持的值类型：{type(item).__name__}")

    def reduce(self) -> None:
        self.emit(b"R")

    def build(self) -> None:
        self.emit(b"b")

    def stop(self) -> None:
        self.emit(b".")


def _check_reduce_values(value: Any, protocol: int, label: str) -> list[str]:
    errs: list[str] = []
    if isinstance(value, (bytes, bytearray)):
        if protocol < 3:
            errs.append(f"{label} 含 bytes 值，需要 pickle 协议 3+")
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            errs.extend(_check_reduce_values(item, protocol, f"{label}[{i}]"))
    elif isinstance(value, dict):
        for key, item in value.items():
            errs.extend(_check_reduce_values(key, protocol, label))
            errs.extend(_check_reduce_values(item, protocol, label))
    elif not (value is None or isinstance(value, (str, int, float, bool))):
        errs.append(f"{label} 含有不可序列化的 JSON 值类型：{type(value).__name__}")
    return errs


def _build_reduce_bytes(spec: dict[str, Any], protocol: int) -> bytes:
    module = str(spec.get("callable_module", "")).strip()
    name = str(spec.get("callable_name", "")).strip()
    args = spec.get("args") or []
    state = spec.get("state")
    em = _Emitter(protocol)
    if protocol >= 2:
        em.emit(b"\x80" + bytes([protocol]))  # PROTO: make the stream self-describing
    em.global_callable(module, name)
    if not isinstance(args, list):
        raise SerializationError("args 必须是列表")
    em.tuple_from(args)
    em.reduce()
    if state is not None:
        em.value(state)
        em.build()
    em.stop()
    return bytes(em.buf)


# ---------------------------------------------------------------------------
# Opcode assembler
# ---------------------------------------------------------------------------

_NO_ARG = {
    "NONE", "MARK", "TUPLE", "TUPLE1", "TUPLE2", "TUPLE3", "EMPTY_TUPLE",
    "LIST", "EMPTY_LIST", "APPEND", "APPENDS", "DICT", "EMPTY_DICT",
    "SETITEM", "SETITEMS", "REDUCE", "BUILD", "STOP", "POP", "DUP",
    "NEWTRUE", "NEWFALSE", "MEMOIZE", "POP_MARK", "NEXT_BUFFER",
    "READONLY_BUFFER", "STACK_GLOBAL",
}
_INT_ARG = {"BININT1", "BININT2", "BININT", "LONG1", "PUT", "GET", "BINPUT", "BINGET", "LONG_BINPUT", "LONG_BINGET", "PROTO", "INT", "FLOAT"}
_STR_ARG = {"STRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"}
_BYTES_ARG = {"BINBYTES", "SHORT_BINBYTES", "BINBYTES8"}
_FLOAT_ARG = {"FLOAT", "BINFLOAT"}
_GLOBAL_ARG = {"GLOBAL", "INST"}
_SUPPORTED = _NO_ARG | _INT_ARG | _STR_ARG | _BYTES_ARG | _FLOAT_ARG | _GLOBAL_ARG | {"FRAME", "LONG4"}
SUPPORTED_OPCODE_NAMES: tuple[str, ...] = tuple(sorted(_SUPPORTED))


def _decode_text_literal(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise PickleAsmError("缺少字符串参数")
    try:
        if raw[0] in "'\"":
            value = ast.literal_eval(raw)
            if not isinstance(value, str):
                raise PickleAsmError("需要字符串字面量")
            return value
    except (SyntaxError, ValueError) as exc:
        raise PickleAsmError(f"无法解析字符串字面量：{raw!r}") from exc
    return codecs.decode(raw, "unicode_escape")


def _decode_bytes_literal(raw: str) -> bytes:
    raw = raw.strip()
    if not raw:
        raise PickleAsmError("缺少 bytes 参数")
    if raw[0] in "'\"":
        value = ast.literal_eval(raw)
        return value.encode("utf-8") if isinstance(value, str) else bytes(value)
    try:
        value = ast.literal_eval(raw)
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
    except (SyntaxError, ValueError, TypeError):
        pass
    return codecs.decode(raw, "unicode_escape").encode("latin-1", errors="replace")


def assemble_pickle(text: str, protocol: int = 0) -> bytes:
    """Assemble the small opcode language used by the UI's opcode mode."""
    out = bytearray()
    saw_stop = False
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        name = parts[0].upper()
        arg_text = parts[1].strip() if len(parts) > 1 else ""
        if name not in _OPCODE_BY_NAME:
            raise PickleAsmError(f"第 {lineno} 行：未知 pickle opcode {name!r}")
        if name not in _SUPPORTED:
            raise PickleAsmError(f"第 {lineno} 行：opcode {name} 的组装尚未支持")
        op = _OPCODE_BY_NAME[name]
        if op.proto > protocol:
            raise PickleAsmError(f"第 {lineno} 行：opcode {name} 需要 protocol {op.proto}，当前选择 {protocol}")
        code = op.code.encode("latin-1") if isinstance(op.code, str) else bytes(op.code)
        try:
            if name in _NO_ARG:
                if arg_text:
                    raise PickleAsmError(f"第 {lineno} 行：{name} 不接受参数")
                out.extend(code)
            elif name == "STRING":
                value = _decode_text_literal(arg_text)
                out.extend(_repr_pickle_string(value))
            elif name == "UNICODE":
                value = _decode_text_literal(arg_text)
                out.extend(b"V" + value.encode("raw-unicode-escape") + b"\n")
            elif name in ("BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"):
                raw = _decode_text_literal(arg_text).encode("utf-8")
                if name == "SHORT_BINUNICODE":
                    if len(raw) > 255:
                        raise PickleAsmError(f"第 {lineno} 行：SHORT_BINUNICODE 超过 255 字节")
                    out.extend(code + bytes([len(raw)]) + raw)
                elif name == "BINUNICODE":
                    out.extend(code + _pack_len4(len(raw)) + raw)
                else:
                    out.extend(code + struct.pack("<Q", len(raw)) + raw)
            elif name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
                raw = _decode_bytes_literal(arg_text)
                if name == "SHORT_BINBYTES":
                    if len(raw) > 255:
                        raise PickleAsmError(f"第 {lineno} 行：SHORT_BINBYTES 超过 255 字节")
                    out.extend(code + bytes([len(raw)]) + raw)
                elif name == "SHORT_BINBYTES":
                    out.extend(code + bytes([len(raw)]) + raw)
                elif name == "BINBYTES":
                    out.extend(code + _pack_len4(len(raw)) + raw)
                else:
                    out.extend(code + struct.pack("<Q", len(raw)) + raw)
            elif name == "INT":
                out.extend(b"I" + arg_text.encode("ascii") + b"\n")
            elif name == "FLOAT":
                out.extend(b"F" + arg_text.encode("ascii") + b"\n")
            elif name == "BINFLOAT":
                out.extend(b"G" + struct.pack(">d", float(arg_text)))
            elif name == "GLOBAL":
                value = _decode_text_literal(arg_text)
                out.extend(b"c" + value.encode("utf-8"))
            elif name == "INST":
                value = _decode_text_literal(arg_text)
                out.extend(b"i" + value.encode("utf-8"))
            elif name in ("PROTO",):
                n = int(arg_text, 0)
                if not 0 <= n <= 255:
                    raise PickleAsmError(f"第 {lineno} 行：PROTO 超出范围")
                out.extend(code + bytes([n]))
            elif name == "FRAME":
                n = int(arg_text, 0)
                out.extend(code + struct.pack("<Q", n))
            elif name in ("BININT1", "BININT2", "BININT"):
                n = int(arg_text, 0)
                if name == "BININT1":
                    if not 0 <= n <= 255:
                        raise PickleAsmError(f"第 {lineno} 行：BININT1 超出 0..255")
                    out.extend(code + bytes([n]))
                elif name == "BININT2":
                    if not 0 <= n <= 65535:
                        raise PickleAsmError(f"第 {lineno} 行：BININT2 超出 0..65535")
                    out.extend(code + struct.pack("<H", n))
                else:
                    out.extend(code + struct.pack("<i", n))
            elif name in ("LONG1", "LONG4"):
                n = int(arg_text, 0)
                if name == "LONG1":
                    raw = _int_to_long1(n)
                    if raw[0] > 255:
                        raise PickleAsmError(f"第 {lineno} 行：LONG1 过长")
                    out.extend(code + raw)
                else:
                    raw = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "little", signed=True)
                    out.extend(code + struct.pack("<I", len(raw)) + raw)
            elif name in ("PUT", "GET", "BINPUT", "BINGET", "LONG_BINPUT", "LONG_BINGET"):
                n = int(arg_text, 0)
                if name in ("PUT", "GET"):
                    out.extend(code + repr(n).encode("ascii") + b"\n")
                elif name in ("BINPUT", "BINGET"):
                    if not 0 <= n <= 255:
                        raise PickleAsmError(f"第 {lineno} 行：{name} 超出 0..255")
                    out.extend(code + bytes([n]))
                else:
                    out.extend(code + struct.pack("<I", n))
            else:  # pragma: no cover
                raise PickleAsmError(f"第 {lineno} 行：未实现的 opcode {name}")
        except ValueError as exc:
            if isinstance(exc, PickleAsmError):
                raise
            raise PickleAsmError(f"第 {lineno} 行：参数无效：{arg_text!r}") from exc
        if name == "STOP":
            saw_stop = True
    if not out:
        raise PickleAsmError("opcode 序列为空")
    if not saw_stop:
        raise PickleAsmError("opcode 序列缺少 STOP (.)")
    return bytes(out)


def _ops_to_source(data: bytes, protocol: int | None = None) -> tuple[str, int]:
    """Convert supported opcodes back to assembler source lines."""
    lines: list[str] = []
    detected_proto = protocol if protocol is not None else 0
    for op, arg, pos in pickletools.genops(data):
        name = op.name
        if protocol is None:
            detected_proto = max(detected_proto, int(op.proto))
        if name not in _SUPPORTED:
            raise PickleAsmError(f"暂不支持反向编辑 opcode {name}（偏移 {pos}）")
        if name in _NO_ARG:
            lines.append(name)
        elif name in ("GLOBAL", "INST"):
            # pickletools reports GLOBAL as "module name"; the wire syntax needs newlines.
            parts = str(arg).split(" ", 1)
            if len(parts) != 2:
                raise PickleAsmError(f"无法拆解 {name} 参数：{arg!r}")
            wire_arg = parts[0] + "\n" + parts[1] + "\n"
            lines.append(f"{name} {wire_arg!r}")
        elif name in ("STRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8"):
            lines.append(f"{name} {str(arg)!r}")
        elif name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
            lines.append(f"{name} {bytes(arg)!r}")
        elif name == "INT":
            if arg is True:
                lines.append("INT 01")
            elif arg is False:
                lines.append("INT 00")
            else:
                lines.append(f"INT {int(arg)}")
        elif name in ("BININT1", "BININT2", "BININT", "LONG1", "LONG4", "PUT", "GET", "BINPUT", "BINGET", "LONG_BINPUT", "LONG_BINGET", "FRAME"):
            lines.append(f"{name} {arg}")
        elif name in ("FLOAT", "BINFLOAT"):
            lines.append(f"{name} {format(arg, '.17g') if isinstance(arg, float) else arg}")
        elif name == "PROTO":
            detected_proto = int(arg)
            lines.append(f"PROTO {arg}")
        else:  # pragma: no cover
            raise PickleAsmError(f"未知 opcode {name}")
    return "\n".join(lines), (protocol if protocol is not None else detected_proto)


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class PickleBuilder(FormatBuilder):
    format_id = "pickle"
    display_name = "Python pickle"
    file_extension = ".pkl"
    text_output = False

    def __init__(self) -> None:
        self.last_error = ""

    def _root_block(self, graph: ObjectGraph) -> ObjectBlock | None:
        return graph.block(graph.root_id) if graph.root_id else (graph.blocks[0] if graph.blocks else None)

    def _spec(self, graph: ObjectGraph) -> dict[str, Any]:
        block = self._root_block(graph)
        if block is None:
            return {}
        base = dict(block.format_specific or {})
        if "mode" not in base:
            base["mode"] = "reduce"
        if "protocol" not in base:
            base["protocol"] = 0
        return base

    def _protocol(self, spec: dict[str, Any]) -> int:
        raw = spec.get("protocol", 0)
        try:
            proto = int(raw)
        except (TypeError, ValueError):
            return -1
        return proto if proto in PROTOCOLS else -1

    def errors(self, graph: ObjectGraph) -> list[str]:
        errs: list[str] = []
        block = self._root_block(graph)
        if block is None:
            return errs
        spec = block.format_specific or {}
        mode = spec.get("mode", "reduce")
        proto = self._protocol(spec)
        if proto < 0:
            errs.append(f"pickle 协议版本无效：{spec.get('protocol')!r}（可选 0..5）。")
        if mode == "reduce":
            module = str(spec.get("callable_module", "")).strip()
            name = str(spec.get("callable_name", "")).strip()
            if not module or not IDENT_RE.match(module):
                errs.append("Reduce 模式需要有效的 callable_module（例如 posix、builtins）。")
            if not name or not IDENT_RE.match(name):
                errs.append("Reduce 模式需要有效的 callable_name（例如 system、eval）。")
            args = spec.get("args", [])
            if not isinstance(args, list):
                errs.append("Reduce 模式的 args 必须是 JSON 数组。")
            else:
                if proto >= 0:
                    errs.extend(_check_reduce_values(args, proto, "args"))
                state = spec.get("state")
                if proto >= 0:
                    errs.extend(_check_reduce_values(state, proto, "state"))
        elif mode == "opcode":
            source = str(spec.get("opcode_source", ""))
            try:
                data = assemble_pickle(source, proto if proto >= 0 else 0)
                self._validate_ops(data)
            except PickleAsmError as exc:
                errs.append(f"opcode 组装错误：{exc}")
        else:
            errs.append(f"未知的 pickle 模式：{mode!r}（可选 reduce / opcode）。")
        return _dedupe(errs)

    def _validate_ops(self, data: bytes) -> None:
        count = 0
        last = None
        try:
            for op, arg, pos in pickletools.genops(data):
                count += 1
                last = op.name
        except Exception as exc:
            raise PickleAsmError(f"pickletools 无法解析生成的字节：{exc}") from exc
        if count == 0:
            raise PickleAsmError("没有可解析的 opcode")
        if last != "STOP":
            raise PickleAsmError("最后一个 opcode 必须是 STOP")

    def validate(self, graph: ObjectGraph) -> list[str]:
        warnings: list[str] = []
        spec = self._spec(graph)
        if spec.get("mode", "reduce") == "reduce":
            for text in [str(spec.get("callable_module", "")), str(spec.get("callable_name", "")), str(spec.get("args", ""))]:
                for mark in re.findall(r"\{[A-Za-z_][A-Za-z0-9_]*\}", text):
                    if mark not in warnings:
                        warnings.append(f"存在未替换的占位符：{mark}")
        if graph.blocks:
            reachable = {graph.root_id}
            for block in graph.blocks:
                if block.id != graph.root_id:
                    warnings.append(f"块 {block.id} 不用于 pickle 生成（仅根块 {graph.root_id} 生效）。")
        return _dedupe(warnings)

    def generate(self, graph: ObjectGraph) -> bytes:
        errs = structural_errors(graph) + self.errors(graph)
        if errs:
            raise SerializationError("；".join(errs))
        spec = self._spec(graph)
        protocol = self._protocol(spec)
        if spec.get("mode", "reduce") == "opcode":
            data = assemble_pickle(str(spec.get("opcode_source", "")), protocol)
        else:
            data = _build_reduce_bytes(spec, protocol)
        self._validate_ops(data)
        return data

    def preview_text(self, data: bytes) -> str:
        buf = io.StringIO()
        try:
            pickletools.dis(data, out=buf, annotate=0)
        except Exception as exc:
            return f"pickletools 反汇编失败：{exc}\n\n" + hexdump(data)
        return buf.getvalue().rstrip()

    def text_view(self, data: bytes) -> str:
        return self.preview_text(data)

    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        self.last_error = ""
        try:
            source, protocol = _ops_to_source(data)
            # Re-assemble as a sanity check so unsupported argument syntax is caught now.
            assemble_pickle(source, protocol)
        except Exception as exc:
            self.last_error = f"pickle 反向解析失败：{exc}"
            return None
        spec = {
            "mode": "opcode",
            "protocol": protocol,
            "callable_module": "",
            "callable_name": "",
            "args": [],
            "state": None,
            "opcode_source": source,
        }
        block = ObjectBlock(id="obj1", class_name="pickle-opcodes", properties=[], format_specific=spec)
        return ObjectGraph(blocks=[block], root_id="obj1", format="pickle", format_version=str(protocol))


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out
