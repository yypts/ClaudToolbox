"""Format registry and the single generation / import pipeline."""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass, field
from typing import Any

from deser_tui.core.encoding import b64decode, b64encode
from deser_tui.core.graph import FORMAT_ORDER, FORMATS, ObjectGraph
from deser_tui.core.validator import structural_errors
from deser_tui.formats.base import FormatBuilder, SerializationError
from deser_tui.formats.dotnet import DotNetBuilder
from deser_tui.formats.java import JavaBuilder
from deser_tui.formats.php import PhpBuilder
from deser_tui.formats.pickle_fmt import PickleBuilder
from deser_tui.formats.ruby import RubyBuilder
from deser_tui.formats.yaml_fmt import YamlBuilder


@dataclass
class GenerationResult:
    format: str
    data: bytes = b""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    preview: str = ""
    text_view: str = ""
    ext: str = ".bin"

    @property
    def valid(self) -> bool:
        return not self.errors

    @property
    def base64(self) -> str:
        return b64encode(self.data) if self.data else ""

    @property
    def hex_preview(self) -> str:
        from deser_tui.core.encoding import hexdump

        return hexdump(self.data)

    @property
    def is_text_payload(self) -> bool:
        return self.format in ("php", "yaml")


_BUILDERS: dict[str, FormatBuilder] = {
    "php": PhpBuilder(),
    "java": JavaBuilder(),
    "pickle": PickleBuilder(),
    "ruby": RubyBuilder(),
    "dotnet": DotNetBuilder(),
    "yaml": YamlBuilder(),
}


def get_builder(fmt: str) -> FormatBuilder:
    builder = _BUILDERS.get(fmt)
    if builder is None:
        raise SerializationError(f"不支持的格式：{fmt!r}")
    return builder


def generate(graph: ObjectGraph) -> GenerationResult:
    """Validate and generate without ever executing the resulting payload."""
    result = GenerationResult(format=graph.format, ext=".bin")
    try:
        builder = get_builder(graph.format)
    except SerializationError as exc:
        result.errors.append(str(exc))
        return result
    result.ext = builder.file_extension
    try:
        errors = structural_errors(graph) + builder.errors(graph)
    except Exception as exc:  # keep the UI alive even on unexpected graph shapes
        result.errors.append(f"校验失败：{type(exc).__name__}: {exc}")
        return result
    try:
        warnings = builder.validate(graph)
    except Exception as exc:
        warnings = [f"警告生成失败：{type(exc).__name__}: {exc}"]
    result.errors = _dedupe(errors)
    result.warnings = _dedupe(warnings)
    if result.errors:
        return result
    try:
        data = builder.generate(graph)
        result.data = bytes(data)
        result.preview = builder.preview_text(result.data)
        result.text_view = builder.text_view(result.data)
    except SerializationError as exc:
        result.errors.append(str(exc))
    except Exception as exc:
        result.errors.append(f"生成失败：{type(exc).__name__}: {exc}")
    return result


def import_payload(fmt: str, text: str, *, base64_encoded: bool) -> ObjectGraph:
    """Decode pasted data and convert it to a graph. Raises SerializationError."""
    try:
        builder = get_builder(fmt)
    except SerializationError:
        raise
    if fmt not in FORMATS:
        raise SerializationError(f"不支持的格式：{fmt!r}")
    if base64_encoded:
        try:
            data = b64decode(text)
        except (binascii.Error, ValueError) as exc:
            raise SerializationError(f"Base64 解码失败：{exc}") from exc
    elif fmt in ("java", "pickle", "ruby", "dotnet"):
        # Binary formats are normally pasted as Base64; also accept escaped hex text as a convenience.
        stripped = text.strip()
        if stripped.startswith("\\x") or "\\x" in stripped[:32]:
            try:
                data = bytes(int(part, 16) for part in stripped.replace("\\x", " ").split())
            except ValueError as exc:
                raise SerializationError("二进制格式请粘贴 Base64（或 \\xNN 形式）") from exc
        else:
            raise SerializationError("二进制格式（Java/Pickle/Ruby/.NET）请勾选“Base64 输入”。")
    else:
        data = text.encode("utf-8")
    graph = builder.parse_blocks(data)
    if graph is None:
        raise SerializationError(getattr(builder, "last_error", "") or "无法解析该载荷。")
    if graph.format != fmt:
        graph.format = fmt
    return graph


def export_payload(result: GenerationResult, path: str) -> str:
    from pathlib import Path

    target = Path(path).expanduser()
    if not target.is_absolute():
        override = os.environ.get("CLAUD_TOOLBOX_EXPORT_DIR", "").strip()
        if override:
            target = Path(override).expanduser() / target
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(result.data)
    return str(target)


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out
