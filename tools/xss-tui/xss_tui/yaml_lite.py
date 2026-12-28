"""Small YAML subset loader (stdlib only) for preset files.

Supports indentation-based maps/lists, inline ``[a, b]`` lists, inline
``{k: v}`` maps, quoted scalars, comments, and JSON files.  It intentionally
does not implement anchors, tags or block scalars; unknown constructs raise
:class:`PresetFormatError` so the registry can report them as non-fatal issues.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class PresetFormatError(ValueError):
    """Invalid or unsupported preset syntax."""


@dataclass
class _Line:
    number: int
    indent: int
    content: str


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {'"', "'"}:
            quote = char
            continue
        if char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _preprocess(text: str) -> list[_Line]:
    lines: list[_Line] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise PresetFormatError(f"第 {number} 行：缩进不能使用 Tab")
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if cleaned.lstrip().startswith("---") and cleaned.strip() == "---":
            continue
        lines.append(_Line(number, indent, cleaned.strip()))
    return lines


def _find_mapping_colon(text: str) -> int:
    quote: str | None = None
    depth = 0
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if quote:
            if char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in {'"', "'"}:
            quote = char
        elif char in "[{(":
            depth += 1
        elif char in "]})":
            depth -= 1
        elif char == ":" and depth == 0:
            if index + 1 == len(text) or text[index + 1].isspace():
                return index
    return -1


def _split_inline(text: str, delimiter: str = ",") -> list[str]:
    items: list[str] = []
    quote: str | None = None
    depth = 0
    escaped = False
    current: list[str] = []
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if quote:
            current.append(char)
            if char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in {'"', "'"}:
            quote = char
            current.append(char)
        elif char in "[{(":
            depth += 1
            current.append(char)
        elif char in "]})":
            depth -= 1
            current.append(char)
        elif char == delimiter and depth == 0:
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current or items:
        items.append("".join(current).strip())
    return [item for item in items if item != ""]


def _parse_scalar(text: str) -> Any:
    text = text.strip()
    if not text:
        return ""
    if text.startswith('"') and text.endswith('"'):
        try:
            return json.loads(text)
        except Exception as exc:
            raise PresetFormatError(f"无效双引号字符串：{text}") from exc
    if text.startswith("'") and text.endswith("'"):
        return text[1:-1].replace("''", "'")
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [] if not inner else [_parse_scalar(item) for item in _split_inline(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        result: dict[str, Any] = {}
        if not inner:
            return result
        for item in _split_inline(inner):
            colon = _find_mapping_colon(item)
            if colon < 0:
                raise PresetFormatError(f"无效内联映射：{text}")
            key = _parse_scalar(item[:colon])
            result[str(key)] = _parse_scalar(item[colon + 1 :])
        return result
    lowered = text.lower()
    if lowered in {"null", "~"}:
        return None
    if lowered in {"true", "yes"}:
        return True
    if lowered in {"false", "no"}:
        return False
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            pass
    if re.fullmatch(r"-?(?:\d+\.\d*|\.\d+)", text):
        try:
            return float(text)
        except ValueError:
            pass
    if text.startswith(("|", ">")):
        raise PresetFormatError("不支持块标量（| / >），请使用引号字符串")
    return text


def _parse_node(lines: list[_Line], index: int, indent: int) -> tuple[Any, int]:
    if index >= len(lines):
        return None, index
    if lines[index].content.startswith("- ") or lines[index].content == "-":
        return _parse_list(lines, index, indent)
    return _parse_map(lines, index, indent)


def _parse_map(lines: list[_Line], index: int, indent: int) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while index < len(lines):
        line = lines[index]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise PresetFormatError(f"第 {line.number} 行：缩进不一致")
        if line.content.startswith("- ") or line.content == "-":
            raise PresetFormatError(f"第 {line.number} 行：映射中混入列表项")
        colon = _find_mapping_colon(line.content)
        if colon < 0:
            raise PresetFormatError(f"第 {line.number} 行：缺少 ':'")
        key = str(_parse_scalar(line.content[:colon]))
        rest = line.content[colon + 1 :].strip()
        index += 1
        if rest == "":
            if index < len(lines) and lines[index].indent > indent:
                value, index = _parse_node(lines, index, lines[index].indent)
            else:
                value = {}
        else:
            value = _parse_scalar(rest)
        result[key] = value
    return result, index


def _parse_list(lines: list[_Line], index: int, indent: int) -> tuple[list[Any], int]:
    result: list[Any] = []
    while index < len(lines):
        line = lines[index]
        if line.indent < indent:
            break
        if line.indent > indent:
            raise PresetFormatError(f"第 {line.number} 行：缩进不一致")
        if not (line.content.startswith("- ") or line.content == "-"):
            break
        rest = line.content[1:].strip()
        index += 1
        if rest == "":
            if index < len(lines) and lines[index].indent > indent:
                value, index = _parse_node(lines, index, lines[index].indent)
            else:
                value = None
            result.append(value)
            continue
        colon = _find_mapping_colon(rest)
        if colon >= 0 and not rest.startswith(("{", "[")):
            # Inline first key of a mapping item.
            key = str(_parse_scalar(rest[:colon]))
            first_rest = rest[colon + 1 :].strip()
            item: dict[str, Any] = {}
            if first_rest == "":
                if index < len(lines) and lines[index].indent > indent:
                    value, index = _parse_node(lines, index, lines[index].indent)
                else:
                    value = {}
            else:
                value = _parse_scalar(first_rest)
            item[key] = value
            if index < len(lines) and lines[index].indent > indent:
                continuation_indent = lines[index].indent
                continuation, index = _parse_map(lines, index, continuation_indent)
                item.update(continuation)
            result.append(item)
        else:
            result.append(_parse_scalar(rest))
            if index < len(lines) and lines[index].indent > indent:
                raise PresetFormatError(f"第 {lines[index].number} 行：标量后出现意外缩进")
    return result, index


def parse_yaml(text: str) -> Any:
    lines = _preprocess(text)
    if not lines:
        return None
    root_indent = lines[0].indent
    value, index = _parse_node(lines, 0, root_indent)
    if index < len(lines):
        raise PresetFormatError(f"第 {lines[index].number} 行：无法解析的剩余内容")
    return value


def load_preset_file(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if path.suffix.lower() == ".json" or stripped.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise PresetFormatError(f"JSON 解析失败：{exc}") from exc
    return parse_yaml(text)


def extract_rows(data: Any, key: str) -> list[dict[str, Any]]:
    """Return a list of mapping rows from a wrapper map or top-level list."""

    rows: Any = data
    if isinstance(data, dict):
        if key in data:
            rows = data[key]
        elif "id" in data or "name" in data:
            rows = [data]
        else:
            raise PresetFormatError(f"缺少顶层键 {key!r}")
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise PresetFormatError(f"{key} 必须是列表")
    result: list[dict[str, Any]] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise PresetFormatError(f"{key}[{index}] 必须是映射")
        result.append(row)
    return result


__all__ = [
    "PresetFormatError",
    "parse_yaml",
    "load_preset_file",
    "extract_rows",
]
