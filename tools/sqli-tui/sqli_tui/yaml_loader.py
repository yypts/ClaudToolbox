"""A small, dependency-free YAML subset loader.

The core logic is limited to the Python standard library (the GUI layer only
adds CustomTkinter).  Presets are stored in YAML-like files, so this module
implements the subset that the preset files need:

* block mappings and block sequences
* plain and quoted scalars (single / double quotes)
* flow lists and flow mappings
* comments, ``---`` document markers
* booleans, null, integers, floats

It is not intended to be a complete YAML 1.2 implementation.  Files that are
valid JSON are accepted too, because JSON is a subset of YAML.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class YamlError(ValueError):
    """Raised when a preset file cannot be parsed."""


_INT_RE = re.compile(r"[-+]?(?:0|[1-9][0-9]*)\Z")
_FLOAT_RE = re.compile(r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?\Z")


@dataclass(frozen=True)
class _Line:
    indent: int
    content: str
    lineno: int


def _strip_comment(text: str) -> str:
    """Remove a trailing YAML comment, respecting quoted strings."""

    out: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(text):
        char = text[i]
        if quote == '"':
            out.append(char)
            if char == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                quote = None
        elif quote == "'":
            out.append(char)
            if char == "'" and i + 1 < len(text) and text[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if char == "'":
                quote = None
        else:
            if char in ("'", '"'):
                quote = char
                out.append(char)
            elif char == "#" and (i == 0 or text[i - 1].isspace()):
                break
            else:
                out.append(char)
        i += 1
    return "".join(out).rstrip()


def _find_colon(text: str) -> int | None:
    """Return the index of the mapping colon, outside of quotes/brackets."""

    quote: str | None = None
    depth = 0
    i = 0
    while i < len(text):
        char = text[i]
        if quote == '"':
            if char == "\\" and i + 1 < len(text):
                i += 2
                continue
            if char == '"':
                quote = None
        elif quote == "'":
            if char == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            if char == "'":
                quote = None
        else:
            if char in ("'", '"'):
                quote = char
            elif char in "[{(":
                depth += 1
            elif char in "]})":
                depth = max(0, depth - 1)
            elif char == ":" and depth == 0:
                if i + 1 == len(text) or text[i + 1].isspace():
                    return i
        i += 1
    return None


def _split_flow(text: str) -> list[str]:
    """Split a flow collection on top-level commas."""

    parts: list[str] = []
    start = 0
    quote: str | None = None
    depth = 0
    i = 0
    while i < len(text):
        char = text[i]
        if quote == '"':
            if char == "\\" and i + 1 < len(text):
                i += 2
                continue
            if char == '"':
                quote = None
        elif quote == "'":
            if char == "'" and i + 1 < len(text) and text[i + 1] == "'":
                i += 2
                continue
            if char == "'":
                quote = None
        else:
            if char in ("'", '"'):
                quote = char
            elif char in "[{(":
                depth += 1
            elif char in "]})":
                depth = max(0, depth - 1)
            elif char == "," and depth == 0:
                parts.append(text[start:i].strip())
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_scalar(text: str) -> Any:
    text = text.strip()
    if text == "":
        return None
    if text[0] == '"' and text[-1] == '"':
        try:
            return json.loads(text)
        except json.JSONDecodeError as error:
            raise YamlError(f"invalid double-quoted string: {error.msg}") from error
    if text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_flow(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        mapping: dict[str, Any] = {}
        for part in _split_flow(inner):
            colon = _find_colon(part)
            if colon is None:
                raise YamlError(f"invalid flow mapping entry: {part!r}")
            key = str(_parse_scalar(part[:colon].strip()))
            mapping[key] = _parse_scalar(part[colon + 1 :])
        return mapping

    lowered = text.lower()
    if lowered in {"null", "~"}:
        return None
    if lowered in {"true", "yes", "on"}:
        return True
    if lowered in {"false", "no", "off"}:
        return False
    if _INT_RE.fullmatch(text):
        try:
            return int(text)
        except ValueError:
            pass
    if _FLOAT_RE.fullmatch(text):
        try:
            return float(text)
        except ValueError:
            pass
    return text


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines: list[_Line] = []
        raw_lines = text.splitlines()
        for lineno, raw in enumerate(raw_lines, start=1):
            if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
                raise YamlError(f"line {lineno}: tabs are not supported for indentation")
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            content = _strip_comment(raw[indent:])
            if not content:
                continue
            if content in {"---", "..."}:
                if indent == 0:
                    continue
                raise YamlError(f"line {lineno}: document marker must not be indented")
            self.lines.append(_Line(indent, content, lineno))
        self.index = 0

    def parse(self) -> Any:
        if not self.lines:
            return {}
        first = self.lines[0]
        if first.indent != 0:
            raise YamlError(f"line {first.lineno}: top-level content must not be indented")
        value = self._parse_node(0)
        if self.index < len(self.lines):
            line = self.lines[self.index]
            raise YamlError(f"line {line.lineno}: unexpected content {line.content!r}")
        return value

    def _parse_node(self, indent: int) -> Any:
        if self.index >= len(self.lines):
            return None
        line = self.lines[self.index]
        if line.indent != indent:
            raise YamlError(f"line {line.lineno}: unexpected indentation")
        if line.content == "-" or line.content.startswith("- "):
            return self._parse_sequence(indent)
        return self._parse_mapping(indent)

    def _parse_sequence(self, indent: int) -> list[Any]:
        result: list[Any] = []
        while self.index < len(self.lines):
            line = self.lines[self.index]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlError(f"line {line.lineno}: unexpected indentation in sequence")
            if not (line.content == "-" or line.content.startswith("- ")):
                break
            rest = line.content[1:].lstrip()
            if rest == "":
                self.index += 1
                if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                    result.append(self._parse_node(self.lines[self.index].indent))
                else:
                    result.append(None)
                continue

            colon = _find_colon(rest)
            if colon is not None:
                key = str(_parse_scalar(rest[:colon].strip()))
                value_text = rest[colon + 1 :].strip()
                self.index += 1
                item: dict[str, Any] = {}
                if value_text == "":
                    if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                        item[key] = self._parse_node(self.lines[self.index].indent)
                    else:
                        item[key] = None
                else:
                    item[key] = _parse_scalar(value_text)
                # The remaining keys of this sequence item are indented under
                # the dash.  They are parsed as one mapping and merged.
                if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                    extra = self._parse_node(self.lines[self.index].indent)
                    if not isinstance(extra, dict):
                        line = self.lines[self.index - 1]
                        raise YamlError(
                            f"line {line.lineno}: expected mapping after sequence item"
                        )
                    item.update(extra)
                result.append(item)
            else:
                result.append(_parse_scalar(rest))
                self.index += 1
        return result

    def _parse_mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while self.index < len(self.lines):
            line = self.lines[self.index]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise YamlError(f"line {line.lineno}: unexpected indentation in mapping")
            if line.content == "-" or line.content.startswith("- "):
                break
            colon = _find_colon(line.content)
            if colon is None:
                raise YamlError(
                    f"line {line.lineno}: expected 'key: value', got {line.content!r}"
                )
            key = str(_parse_scalar(line.content[:colon].strip()))
            value_text = line.content[colon + 1 :].strip()
            self.index += 1
            if value_text == "":
                # YAML permits an "indentless sequence" directly under a key.
                if self.index < len(self.lines) and self.lines[self.index].indent > indent:
                    result[key] = self._parse_node(self.lines[self.index].indent)
                elif (
                    self.index < len(self.lines)
                    and self.lines[self.index].indent == indent
                    and (
                        self.lines[self.index].content == "-"
                        or self.lines[self.index].content.startswith("- ")
                    )
                ):
                    result[key] = self._parse_sequence(indent)
                else:
                    result[key] = None
            else:
                result[key] = _parse_scalar(value_text)
        return result


def load_yaml(text: str) -> Any:
    """Parse a YAML subset (or JSON) string."""

    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        pass
    return _Parser(text).parse()


def load_yaml_file(path: Path) -> Any:
    """Read and parse a preset file.  Empty files load as ``{}``."""

    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as error:
        raise YamlError(f"cannot read {path}: {error}") from error
    try:
        return load_yaml(text)
    except YamlError as error:
        raise YamlError(f"{path}: {error}") from error
