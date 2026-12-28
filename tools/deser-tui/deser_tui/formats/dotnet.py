""".NET BinaryFormatter (NRBF) skeleton/template support.

The tool does not synthesise BinaryFormatter object records.  It validates a
user-supplied payload generated elsewhere (for example by ysoserial.net),
exposes its header, and performs literal string parameter replacements.
"""

from __future__ import annotations

import base64
import binascii
import struct
from typing import Any

from deser_tui.core.encoding import b64decode, hexdump
from deser_tui.core.graph import FORMATS, ObjectBlock, ObjectGraph
from deser_tui.formats.base import FormatBuilder, SerializationError

NRBF_RECORD_NAMES = {
    0: "SerializedStreamHeader",
    1: "ClassWithId",
    2: "SystemClassWithMembers",
    3: "ClassWithMembers",
    4: "SystemClassWithMembersAndTypes",
    5: "ClassWithMembersAndTypes",
    6: "BinaryObjectString",
    7: "BinaryArray",
    8: "MemberPrimitiveTyped",
    9: "MemberReference",
    10: "ObjectNull",
    11: "MessageEnd",
    12: "BinaryLibrary",
    13: "ObjectNullMultiple256",
    14: "ObjectNullMultiple",
    15: "ArraySinglePrimitive",
    16: "ArraySingleObject",
    17: "ArraySingleString",
    21: "MethodCall",
    22: "MethodResponse",
}


class NRBFError(ValueError):
    pass


def parse_nrbf_header(data: bytes) -> dict[str, int]:
    """Parse the fixed 17-byte SerializedStreamHeader record."""
    if len(data) < 17:
        raise NRBFError(f"数据过短（{len(data)} 字节），无法容纳 17 字节的 SerializedStreamHeader")
    record_type, root_id, header_id, major, minor = struct.unpack_from("<Biiii", data, 0)
    if record_type != 0:
        raise NRBFError(f"首记录类型为 {record_type}，不是 SerializedStreamHeader(0)")
    if not (0 <= major <= 10 and 0 <= minor <= 10):
        raise NRBFError(f"版本字段异常：{major}.{minor}")
    return {
        "record_type": record_type,
        "root_id": root_id,
        "header_id": header_id,
        "major": major,
        "minor": minor,
    }


class DotNetBuilder(FormatBuilder):
    format_id = "dotnet"
    display_name = ".NET BinaryFormatter (NRBF)"
    file_extension = ".bin"
    text_output = False

    def __init__(self) -> None:
        self.last_error = ""

    def _block(self, graph: ObjectGraph) -> ObjectBlock | None:
        return graph.block(graph.root_id) if graph.root_id else (graph.blocks[0] if graph.blocks else None)

    def _decode_base(self, raw: Any) -> bytes | None:
        if not isinstance(raw, str) or not raw.strip():
            return None
        try:
            return b64decode(raw)
        except (binascii.Error, ValueError) as exc:
            raise NRBFError(f"base_payload_base64 不是有效的 Base64：{exc}") from exc

    def _replacements(self, block: ObjectBlock) -> dict[str, str]:
        raw = block.format_specific.get("replacements", {})
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            raise NRBFError("replacements 必须是 JSON 对象（占位符 -> 替换值）")
        out: dict[str, str] = {}
        for key, value in raw.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise NRBFError("replacements 的键和值都必须是字符串")
            out[key] = value
        return out

    def errors(self, graph: ObjectGraph) -> list[str]:
        errs: list[str] = []
        block = self._block(graph)
        if block is None:
            return errs
        for other in graph.blocks:
            if other.id != graph.root_id:
                errs.append(f"块 {other.id} 不用于 .NET 生成（仅根块 {graph.root_id} 生效）。")
        try:
            data = self._decode_base(block.format_specific.get("base_payload_base64", ""))
            self._replacements(block)
        except NRBFError as exc:
            return errs + [str(exc)]
        if data is None:
            errs.append(
                "骨架模式没有字节载荷：请先由 ysoserial.net 等外部工具生成 BinaryFormatter 载荷，"
                "将 Base64 填入 base_payload_base64 后再生成。"
            )
            return errs
        try:
            parse_nrbf_header(data)
        except NRBFError as exc:
            errs.append(f"BinaryFormatter 头部校验失败：{exc}")
        return errs

    def validate(self, graph: ObjectGraph) -> list[str]:
        warnings: list[str] = []
        block = self._block(graph)
        if block is None:
            return warnings
        try:
            data = self._decode_base(block.format_specific.get("base_payload_base64", ""))
            replacements = self._replacements(block)
        except NRBFError:
            return warnings
        if data is None:
            warnings.append("当前为骨架记录：仅展示链结构与参数说明，不含可生成的字节流。")
            return warnings
        for source, dest in replacements.items():
            count = data.count(source.encode("utf-8"))
            if count == 0:
                warnings.append(f"占位符 {source!r} 在基础载荷中未找到。")
            elif len(source.encode("utf-8")) != len(dest.encode("utf-8")):
                warnings.append(
                    f"替换 {source!r} -> {dest!r} 改变了字节长度（{len(source.encode('utf-8'))} -> {len(dest.encode('utf-8'))}）；"
                    "BinaryFormatter 的字符串记录带长度前缀，做裸字节替换可能使载荷失效。建议保持等长，或替换后在目标环境重新测试。"
                )
        if not replacements and "{CMD}" in block.notes:
            warnings.append("载荷中含有占位符 {CMD}，请填写 replacements 映射。")
        return warnings

    def generate(self, graph: ObjectGraph) -> bytes:
        from deser_tui.core.validator import structural_errors

        errs = structural_errors(graph) + self.errors(graph)
        if errs:
            raise SerializationError("；".join(errs))
        block = self._block(graph)
        assert block is not None
        data = self._decode_base(block.format_specific.get("base_payload_base64", ""))
        if data is None:
            raise SerializationError("缺少 BinaryFormatter 基础载荷")
        for source, dest in self._replacements(block).items():
            data = data.replace(source.encode("utf-8"), dest.encode("utf-8"))
        return data

    def preview_text(self, data: bytes) -> str:
        lines: list[str] = [".NET BinaryFormatter / NRBF (read-only preview)"]
        try:
            header = parse_nrbf_header(data)
            lines.append(f"  RecordType : 0x{header['record_type']:02x} SerializedStreamHeader")
            lines.append(f"  RootId     : {header['root_id']}")
            lines.append(f"  HeaderId   : {header['header_id']}")
            lines.append(f"  Version    : {header['major']}.{header['minor']}")
            next_type = data[17] if len(data) > 17 else None
            if next_type is not None:
                name = NRBF_RECORD_NAMES.get(next_type, "unknown")
                lines.append(f"  NextRecord : 0x{next_type:02x} {name}")
            lines.append(f"  Size       : {len(data)} bytes")
        except NRBFError as exc:
            lines.append(f"  ! {exc}")
        lines.append("")
        lines.append(hexdump(data))
        return "\n".join(lines)

    def text_view(self, data: bytes) -> str:
        return self.preview_text(data)

    def parse_blocks(self, data: bytes) -> ObjectGraph | None:
        self.last_error = ""
        try:
            header = parse_nrbf_header(data)
        except NRBFError as exc:
            self.last_error = f"BinaryFormatter 反向解析失败：{exc}"
            return None
        spec = {
            "mode": "template",
            "base_payload_base64": base64.b64encode(data).decode("ascii"),
            "replacements": {},
            "header": header,
        }
        block = ObjectBlock(
            id="obj1",
            class_name="BinaryFormatter",
            properties=[],
            format_specific=spec,
            notes=f"从已有 NRBF 载荷导入（rootId={header['root_id']}, headerId={header['header_id']}, version={header['major']}.{header['minor']}）。在此修改 replacements 映射并重新生成。",
        )
        return ObjectGraph(blocks=[block], root_id="obj1", format="dotnet", format_version=f"{header['major']}.{header['minor']}")


__all__ = ["DotNetBuilder", "NRBFError", "parse_nrbf_header", "FORMATS"]
