"""A tiny YAML subset parser (stdlib only) for the optional custom-transform file.

Supported syntax is intentionally small and documented in the README:

* mappings and sequences by indentation
* ``- key: value`` sequence items with nested mapping blocks
* inline scalar lists such as ``[at_filtered, dot_filtered]``
* single/double quoted strings, integers, booleans and null
* comments beginning with ``#`` outside quotes

JSON is valid YAML, so a JSON document is accepted as a convenience.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any


class YamlLiteError(ValueError):
    """Raised when the custom file uses syntax outside the supported subset."""


@dataclass(frozen=True)
class _Line:
    indent: int
    content: str


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _split_inline(value: str) -> list[str]:
    parts: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    start = 0
    for index, char in enumerate(value):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(value[start:index])
            start = index + 1
    parts.append(value[start:])
    return [part.strip() for part in parts if part.strip()]


def _parse_scalar(value: str) -> Any:
    value = value.strip()
    if not value:
        return ""
    if value.startswith("["):
        if not value.endswith("]"):
            raise YamlLiteError(f"未闭合的内联列表: {value}")
        return [_parse_scalar(part) for part in _split_inline(value[1:-1])]
    if value.startswith("{"):
        if not value.endswith("}"):
            raise YamlLiteError(f"未闭合的内联映射: {value}")
        mapping: dict[str, Any] = {}
        for part in _split_inline(value[1:-1]):
            entry = _split_entry(part)
            if entry is None:
                raise YamlLiteError(f"无法解析内联映射项: {part}")
            key, rest = entry
            mapping[key] = _parse_scalar(rest)
        return mapping
    if value[0] == "'":
        if len(value) < 2 or not value.endswith("'"):
            raise YamlLiteError(f"未闭合的单引号字符串: {value}")
        # YAML single-quoted strings keep backslashes literal, which is exactly
        # what regex patterns need.  A doubled quote represents one quote.
        return value[1:-1].replace("''", "'")
    if value[0] == '"':
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as error:
            raise YamlLiteError(f"双引号字符串转义不合法: {value}") from error
        if not isinstance(parsed, str):
            raise YamlLiteError(f"期望字符串: {value}")
        return parsed
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    return value


def _split_entry(content: str) -> tuple[str, str] | None:
    """Split ``key: value`` at the first unquoted colon followed by space/EOL."""

    quote: str | None = None
    escaped = False
    for index, char in enumerate(content):
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            if char == "'":
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            continue
        if char == ":" and (index + 1 == len(content) or content[index + 1].isspace()):
            key = content[:index].strip()
            if not key:
                return None
            return key, content[index + 1 :].strip()
    return None


def _is_sequence(content: str) -> bool:
    return content == "-" or content.startswith("- ")


class _Parser:
    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines

    def parse_block(self, index: int, indent: int) -> tuple[Any, int]:
        if index >= len(self.lines) or self.lines[index].indent != indent:
            raise YamlLiteError("缩进不一致，无法定位块")
        if _is_sequence(self.lines[index].content):
            return self.parse_sequence(index, indent)
        return self.parse_mapping(index, indent)

    def parse_mapping(self, index: int, indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent != indent:
                break
            if _is_sequence(line.content):
                break
            entry = _split_entry(line.content)
            if entry is None:
                raise YamlLiteError(f"第 {index + 1} 个有效行不是 key: value: {line.content}")
            key, value = entry
            index += 1
            if value:
                result[key] = _parse_scalar(value)
            elif index < len(self.lines) and self.lines[index].indent > indent:
                result[key], index = self.parse_block(index, self.lines[index].indent)
            else:
                result[key] = None
        return result, index

    def parse_sequence(self, index: int, indent: int) -> tuple[list[Any], int]:
        result: list[Any] = []
        while index < len(self.lines):
            line = self.lines[index]
            if line.indent != indent or not _is_sequence(line.content):
                break
            rest = line.content[1:].lstrip()
            index += 1
            if not rest:
                if index < len(self.lines) and self.lines[index].indent > indent:
                    value, index = self.parse_block(index, self.lines[index].indent)
                else:
                    value = None
                result.append(value)
                continue

            entry = _split_entry(rest)
            if entry is None:
                result.append(_parse_scalar(rest))
                continue

            key, value_text = entry
            item: dict[str, Any] = {}
            if not value_text:
                raise YamlLiteError(
                    "序列项的第一个键必须带内联值（例如 - id: my_transform）；"
                    "嵌套块请放在后续按键的下一行。"
                )
            item[key] = _parse_scalar(value_text)
            while index < len(self.lines) and self.lines[index].indent > indent:
                sub_indent = self.lines[index].indent
                if _is_sequence(self.lines[index].content):
                    raise YamlLiteError("序列项后续行必须是映射键，不支持嵌套列表直接作为项")
                extra, index = self.parse_mapping(index, sub_indent)
                item.update(extra)
            result.append(item)
        return result, index


def parse_yaml_subset(text: str) -> Any:
    """Parse the documented YAML subset, or JSON when the document starts with it."""

    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith(("{", "[")):
        return json.loads(stripped)

    lines: list[_Line] = []
    for raw in text.splitlines():
        uncommented = _strip_comment(raw).rstrip()
        if not uncommented.strip():
            continue
        if uncommented.startswith("\t") or "\t" in uncommented[: len(uncommented) - len(uncommented.lstrip())]:
            raise YamlLiteError("缩进请使用空格，不要使用 Tab")
        indent = len(uncommented) - len(uncommented.lstrip(" "))
        lines.append(_Line(indent=indent, content=uncommented[indent:]))
        if ":" not in uncommented and not _is_sequence(uncommented[indent:]) and uncommented[indent:][:1] not in ("'", '"'):
            # A bare scalar is valid only as an inline sequence item; later
            # parsers give a more specific error when needed.
            continue

    if not lines:
        return {}
    parser = _Parser(lines)
    value, index = parser.parse_block(0, lines[0].indent)
    if index != len(lines):
        raise YamlLiteError(f"第 {index + 1} 个有效行缩进/结构与前面不一致: {lines[index].content}")
    return value
