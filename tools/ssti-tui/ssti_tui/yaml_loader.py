"""A small, dependency-free YAML subset loader.

Only the subset needed by ssti-tui preset files is supported: block maps,
block sequences, flow lists/maps, quoted/plain scalars and literal/folded
block scalars.  The loader never resolves tags, anchors or arbitrary Python
objects; it only produces ``dict``/``list``/``str``/``int``/``float``/``bool``
and ``None``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from pathlib import Path
from typing import Any


class YamlError(ValueError):
    """Raised when a preset file is not valid in the supported subset."""


@dataclass
class _Line:
    index: int
    indent: int
    content: str

    @property
    def number(self) -> int:
        return self.index + 1


_INT_RE = re.compile(r"^[-+]?\d+$")
_FLOAT_RE = re.compile(r"^[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?$")


def _strip_comment(text: str) -> str:
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(text):
        char = text[index]
        if quote == '"':
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
        elif quote == "'":
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 1
                else:
                    quote = None
        else:
            if char in ("'", '"'):
                quote = char
            elif char == "#" and (index == 0 or text[index - 1].isspace()):
                return text[:index].rstrip()
        index += 1
    return text.rstrip()


def _split_top_level(text: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    start = 0
    for index, char in enumerate(text):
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
        elif char in "[{(":
            depth += 1
        elif char in "]})":
            depth -= 1
        elif char == separator and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    tail = text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _split_key_value(text: str) -> tuple[str, str] | None:
    quote: str | None = None
    escaped = False
    depth = 0
    for index, char in enumerate(text):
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
        elif char in "[{(":
            depth += 1
        elif char in "]})":
            depth -= 1
        elif char == ":" and depth == 0:
            if index + 1 == len(text) or text[index + 1].isspace():
                return text[:index].strip(), text[index + 1 :].strip()
    return None


class _Parser:
    def __init__(self, text: str) -> None:
        self.raw_lines = text.splitlines()
        self.i = 0

    def parse(self) -> Any:
        self._skip_ignored()
        if self.i >= len(self.raw_lines):
            return None
        first = self._current()
        assert first is not None
        value = self._parse_block(first.indent)
        self._skip_ignored()
        if self.i < len(self.raw_lines):
            raise YamlError(f"unexpected content on line {self.i + 1}: {self.raw_lines[self.i]!r}")
        return value

    # -- line helpers ---------------------------------------------------
    def _skip_ignored(self) -> None:
        while self.i < len(self.raw_lines):
            raw = self.raw_lines[self.i]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
                self.i += 1
                continue
            if stripped.startswith("\t") or (raw[: len(raw) - len(raw.lstrip(" \t"))].find("\t") >= 0):
                raise YamlError(f"tab indentation is not supported (line {self.i + 1})")
            if _strip_comment(stripped) == "":
                self.i += 1
                continue
            return

    def _current(self) -> _Line | None:
        self._skip_ignored()
        if self.i >= len(self.raw_lines):
            return None
        raw = self.raw_lines[self.i]
        indent = len(raw) - len(raw.lstrip(" "))
        content = _strip_comment(raw[indent:]).strip()
        if not content:
            return None
        return _Line(self.i, indent, content)

    def _advance(self) -> None:
        self.i += 1

    # -- blocks ---------------------------------------------------------
    def _parse_block(self, indent: int) -> Any:
        line = self._current()
        if line is None or line.indent < indent:
            return None
        if line.content == "-" or line.content.startswith("- "):
            return self._parse_sequence(line.indent)
        return self._parse_mapping(line.indent)

    def _parse_sequence(self, indent: int) -> list[Any]:
        result: list[Any] = []
        while True:
            line = self._current()
            if line is None or line.indent != indent:
                break
            if not (line.content == "-" or line.content.startswith("- ")):
                break
            rest = line.content[1:].lstrip()
            self._advance()
            if not rest:
                next_line = self._current()
                if next_line is not None and next_line.indent > indent:
                    result.append(self._parse_block(next_line.indent))
                else:
                    result.append(None)
                continue
            if _split_key_value(rest) is not None and not rest.startswith(("[", "{")):
                map_indent = indent + 2
                result.append(self._parse_mapping_with_first(map_indent, rest, line))
                continue
            # A nested sequence directly after "-" is rare in presets; support it.
            if rest.startswith("- ") or rest == "-":
                result.append(rest[2:].strip() if rest.startswith("- ") else None)
                continue
            if self._is_block_scalar(rest):
                result.append(self._parse_block_scalar(indent, rest))
            else:
                result.append(self._parse_flow(rest, line))
        return result

    def _parse_mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while True:
            line = self._current()
            if line is None or line.indent != indent:
                break
            if line.content == "-" or line.content.startswith("- "):
                break
            pair = _split_key_value(line.content)
            if pair is None:
                raise YamlError(f"expected 'key: value' on line {line.number}")
            key_text, value_text = pair
            self._advance()
            result[self._parse_key(key_text, line)] = self._parse_mapping_value(value_text, indent, line)
        return result

    def _parse_mapping_with_first(self, indent: int, first_content: str, line: _Line) -> dict[str, Any]:
        pair = _split_key_value(first_content)
        if pair is None:
            raise YamlError(f"expected key on line {line.number}")
        result: dict[str, Any] = {}
        key_text, value_text = pair
        result[self._parse_key(key_text, line)] = self._parse_mapping_value(value_text, indent, line)
        result.update(self._parse_mapping(indent))
        return result

    def _parse_mapping_value(self, value_text: str, key_indent: int, line: _Line) -> Any:
        if value_text == "":
            next_line = self._current()
            if next_line is not None and next_line.indent > key_indent:
                return self._parse_block(next_line.indent)
            return None
        if self._is_block_scalar(value_text):
            return self._parse_block_scalar(key_indent, value_text)
        return self._parse_flow(value_text, line)

    # -- scalars --------------------------------------------------------
    def _parse_key(self, key_text: str, line: _Line) -> str:
        value = self._parse_quoted(key_text, line)
        if not isinstance(value, str):
            raise YamlError(f"mapping key must be a string on line {line.number}")
        return value

    @staticmethod
    def _is_block_scalar(text: str) -> bool:
        return bool(re.match(r"^[|>][+-]?\s*$", text))

    def _parse_block_scalar(self, parent_indent: int, indicator: str) -> str:
        style = indicator[0]
        chomp = indicator[1:2]
        collected: list[tuple[int, str]] = []
        block_indent: int | None = None
        while self.i < len(self.raw_lines):
            raw = self.raw_lines[self.i]
            stripped = raw.strip()
            indent = len(raw) - len(raw.lstrip(" "))
            if stripped == "":
                collected.append((10**9, ""))
                self.i += 1
                continue
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            if indent < block_indent:
                break
            collected.append((indent, raw[block_indent:]))
            self.i += 1
        # Trailing blank lines are not meaningful for the preset use case.
        while collected and collected[-1][1] == "":
            collected.pop()
        if not collected:
            return ""
        lines = [text for _, text in collected]
        if style == "|":
            text = "\n".join(lines)
        else:
            paragraphs: list[str] = []
            current: list[str] = []
            for item in lines:
                if item == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                else:
                    current.append(item.strip())
            if current:
                paragraphs.append(" ".join(current))
            text = "\n".join(paragraphs)
        if chomp == "-":
            return text.rstrip("\n")
        if chomp == "+":
            return text + "\n"
        return (text.rstrip("\n") + "\n") if text else ""

    def _parse_quoted(self, text: str, line: _Line) -> Any:
        if len(text) >= 2 and text[0] == text[-1] == '"':
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                # YAML allows a few escapes JSON does not; handle the common ones.
                try:
                    return json.loads(text.replace("\\x", "\\u00"))
                except json.JSONDecodeError as error:
                    raise YamlError(f"invalid double-quoted string on line {line.number}: {error}") from error
        if len(text) >= 2 and text[0] == text[-1] == "'":
            return text[1:-1].replace("''", "'")
        return text

    def _parse_flow(self, text: str, line: _Line) -> Any:
        text = text.strip()
        if text.startswith("[") and text.endswith("]"):
            inner = text[1:-1].strip()
            if not inner:
                return []
            return [self._parse_flow(part, line) for part in _split_top_level(inner)]
        if text.startswith("{") and text.endswith("}"):
            inner = text[1:-1].strip()
            if not inner:
                return {}
            result: dict[str, Any] = {}
            for part in _split_top_level(inner):
                pair = _split_key_value(part)
                if pair is None:
                    raise YamlError(f"invalid inline mapping on line {line.number}")
                key, value = pair
                result[self._parse_key(key, line)] = self._parse_flow(value, line)
            return result
        quoted = self._parse_quoted(text, line)
        if quoted is not text:
            return quoted
        lowered = text.lower()
        if lowered in {"null", "~"}:
            return None
        if lowered == "true":
            return True
        if lowered == "false":
            return False
        if _INT_RE.match(text):
            try:
                return int(text)
            except ValueError:
                pass
        if _FLOAT_RE.match(text):
            try:
                return float(text)
            except ValueError:
                pass
        return text


def load_yaml(text: str) -> Any:
    """Load the supported YAML subset from *text*."""

    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    return _Parser(text).parse()


def load_yaml_file(path: Path | str) -> Any:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise YamlError(f"{path}: file is not UTF-8: {error}") from error
    try:
        return load_yaml(text)
    except YamlError as error:
        raise YamlError(f"{path}: {error}") from error
