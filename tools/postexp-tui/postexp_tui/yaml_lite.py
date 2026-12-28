"""A deliberately small, dependency-free YAML subset parser.

The project must run with only the Python standard library and CustomTkinter, so
PyYAML is not an option.  This parser covers the subset needed by the preset
overlay files:

* block mappings and block lists (including lists of mappings)
* nested mappings/lists via indentation
* plain, single-quoted and double-quoted scalars
* inline lists such as ``[a, b]``
* literal/folded block scalars (``|``, ``|-``, ``|+``, ``>``, ``>-``)
* full-line and inline ``#`` comments
* JSON documents (a JSON object/list is valid YAML)
* indentless sequences under a mapping key

It is intentionally not a general YAML implementation.  Unsupported syntax
raises :class:`YamlLiteError` with a line number instead of guessing.
"""
from __future__ import annotations

import json
import re
from typing import Any

__all__ = ["YamlLiteError", "loads"]


class YamlLiteError(ValueError):
    """Raised when a preset file uses syntax outside the supported subset."""


_BLOCK_HEADER_RE = re.compile(r"^([|>])([+-]?)(\d*)$")
_NUMBER_RE = re.compile(r"^[+-]?(?:\d+\.\d*|\d*\.\d+|\d+)(?:[eE][+-]?\d+)?$")


def _strip_comment(value: str) -> str:
    """Remove an inline comment, respecting quotes.

    A comment starts at ``#`` when it is at the start of the text or preceded
    by whitespace.  This mirrors YAML's requirement of separation so that
    fragments like ``#{...}`` inside a plain scalar can survive.
    """
    quote: str | None = None
    escaped = False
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
        elif char == "#" and (index == 0 or value[index - 1].isspace()):
            return value[:index].rstrip()
    return value.rstrip()


def _find_key_separator(text: str) -> int:
    """Return the index of the mapping colon, or -1.

    A mapping colon is at bracket depth zero, outside quotes, and followed by
    whitespace or end-of-line.  This keeps values such as
    ``{"listDatabases":1}`` and ``db.adminCommand({listDatabases:1})`` intact.
    """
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
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            if index + 1 == len(text) or text[index + 1].isspace():
                return index
    return -1


def _split_flow_items(text: str) -> list[str]:
    """Split the inside of ``[...]`` on top-level commas."""
    parts: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    current: list[str] = []
    for char in text:
        if quote == '"':
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quote = None
            continue
        if quote == "'":
            current.append(char)
            if char == "'":
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
        elif char in "[{(":
            depth += 1
            current.append(char)
        elif char in "]})":
            depth -= 1
            current.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _unquote_double(text: str) -> str:
    try:
        value = json.loads(text)
        if isinstance(value, str):
            return value
    except Exception:
        pass
    # Fallback for YAML-style escapes JSON does not accept.
    body = text[1:-1]
    body = body.replace(r"\\", "\\").replace(r"\"", '"').replace(r"\n", "\n")
    body = body.replace(r"\r", "\r").replace(r"\t", "\t")
    return body


def _parse_scalar(text: str) -> Any:
    value = _strip_comment(text).strip()
    if value == "":
        return None
    if value.startswith("[") and value.endswith("]"):
        inside = value[1:-1].strip()
        if not inside:
            return []
        result = []
        for part in _split_flow_items(inside):
            if part.startswith("[") and part.endswith("]"):
                result.append(_parse_scalar(part))
            else:
                result.append(_parse_scalar(part))
        return result
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return _unquote_double(value)
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    lowered = value.casefold()
    if lowered in ("null", "~"):
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if _NUMBER_RE.match(value):
        try:
            if any(ch in value for ch in ".eE"):
                return float(value)
            return int(value)
        except ValueError:
            return value
    return value


def _parse_key(text: str) -> str:
    key = text.strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] in ("'", '"'):
        parsed = _parse_scalar(key)
        return str(parsed)
    return key


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()
        self.count = len(self.lines)
        self.index = 0

    # -- utilities ---------------------------------------------------------
    def _error(self, message: str, line: int | None = None) -> YamlLiteError:
        number = self.index + 1 if line is None else line + 1
        return YamlLiteError(f"line {number}: {message}")

    def _skip_ignored(self) -> None:
        while self.index < self.count:
            stripped = self.lines[self.index].strip()
            if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
                self.index += 1
                continue
            break

    @staticmethod
    def _indent(raw: str) -> int:
        expanded = raw.replace("\t", "    ")
        return len(expanded) - len(expanded.lstrip(" "))

    def _raw(self, index: int) -> str:
        return self.lines[index].replace("\t", "    ")

    @staticmethod
    def _is_list_line(content: str) -> bool:
        return content == "-" or content.startswith("- ")

    # -- entry point -------------------------------------------------------
    def parse(self) -> Any:
        self._skip_ignored()
        if self.index >= self.count:
            return None
        indent = self._indent(self._raw(self.index))
        result = self._parse_block(indent)
        self._skip_ignored()
        if self.index < self.count:
            raise self._error("unexpected content after document root")
        return result

    def _parse_block(self, indent: int) -> Any:
        self._skip_ignored()
        if self.index >= self.count:
            return None
        raw = self._raw(self.index)
        actual = self._indent(raw)
        if actual < indent:
            return None
        if actual != indent:
            raise self._error("unexpected indentation")
        content = raw[indent:]
        if self._is_list_line(content):
            return self._parse_list(indent)
        return self._parse_mapping(indent)

    # -- mapping -----------------------------------------------------------
    def _parse_mapping(self, indent: int, initial: tuple[str, Any] | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if initial is not None:
            result[initial[0]] = initial[1]
        while True:
            self._skip_ignored()
            if self.index >= self.count:
                break
            raw = self._raw(self.index)
            actual = self._indent(raw)
            if actual < indent:
                break
            if actual > indent:
                raise self._error("unexpected indentation inside mapping")
            content = raw[indent:]
            if self._is_list_line(content):
                break
            colon = _find_key_separator(content)
            if colon < 0:
                raise self._error(f"expected 'key: value', got {content!r}")
            key = _parse_key(content[:colon])
            if not key:
                raise self._error("empty mapping key")
            value_text = content[colon + 1 :]
            self.index += 1
            result[key] = self._parse_value(value_text, indent)
        return result

    # -- sequence ----------------------------------------------------------
    def _parse_list(self, indent: int) -> list[Any]:
        items: list[Any] = []
        while True:
            self._skip_ignored()
            if self.index >= self.count:
                break
            raw = self._raw(self.index)
            actual = self._indent(raw)
            if actual < indent:
                break
            if actual > indent:
                raise self._error("unexpected indentation inside list")
            content = raw[indent:]
            if not self._is_list_line(content):
                break
            after_dash = content[1:]
            extra = len(after_dash) - len(after_dash.lstrip(" "))
            rest = after_dash.lstrip(" ")
            item_indent = indent + 1 + extra
            if rest == "" or rest.startswith("#"):
                self.index += 1
                self._skip_ignored()
                if self.index < self.count:
                    next_raw = self._raw(self.index)
                    next_indent = self._indent(next_raw)
                    if next_indent > indent:
                        items.append(self._parse_block(next_indent))
                        continue
                items.append(None)
                continue
            rest = _strip_comment(rest)
            if rest == "":
                items.append(None)
                self.index += 1
                continue
            colon = _find_key_separator(rest)
            if colon >= 0 and not rest.startswith(("[", "{")):
                key = _parse_key(rest[:colon])
                value_text = rest[colon + 1 :]
                self.index += 1
                first_value = self._parse_value(value_text, item_indent)
                item = self._parse_list_mapping_continuation(item_indent, key, first_value)
                items.append(item)
                continue
            if rest.startswith("[") and rest.endswith("]"):
                items.append(_parse_scalar(rest))
                self.index += 1
                continue
            items.append(_parse_scalar(rest))
            self.index += 1
        return items

    def _parse_list_mapping_continuation(
        self, item_indent: int, first_key: str, first_value: Any
    ) -> dict[str, Any]:
        mapping: dict[str, Any] = {first_key: first_value}
        while True:
            self._skip_ignored()
            if self.index >= self.count:
                break
            raw = self._raw(self.index)
            actual = self._indent(raw)
            if actual < item_indent:
                break
            if actual > item_indent:
                raise self._error("unexpected indentation in list item mapping")
            content = raw[item_indent:]
            if self._is_list_line(content):
                break
            colon = _find_key_separator(content)
            if colon < 0:
                raise self._error(f"expected 'key: value', got {content!r}")
            key = _parse_key(content[:colon])
            if not key:
                raise self._error("empty mapping key")
            value_text = content[colon + 1 :]
            self.index += 1
            mapping[key] = self._parse_value(value_text, item_indent)
        return mapping

    # -- values ------------------------------------------------------------
    def _parse_value(self, value_text: str, parent_indent: int) -> Any:
        cleaned = _strip_comment(value_text).strip()
        header = _BLOCK_HEADER_RE.match(cleaned)
        if header:
            return self._parse_block_scalar(header.group(1), header.group(2), parent_indent)
        if cleaned == "":
            self._skip_ignored()
            if self.index >= self.count:
                return None
            raw = self._raw(self.index)
            actual = self._indent(raw)
            content = raw[actual:] if actual <= len(raw) else ""
            if actual > parent_indent:
                return self._parse_block(actual)
            # YAML permits an "indentless sequence" directly under a key.
            if actual == parent_indent and self._is_list_line(content):
                return self._parse_list(actual)
            return None
        return _parse_scalar(cleaned)

    def _parse_block_scalar(self, style: str, chomp: str, parent_indent: int) -> str:
        collected: list[str] = []
        while self.index < self.count:
            raw = self._raw(self.index)
            if raw.strip() == "":
                collected.append("")
                self.index += 1
                continue
            indent = self._indent(raw)
            if indent <= parent_indent:
                break
            collected.append(raw)
            self.index += 1
        non_empty_indents = [self._indent(line) for line in collected if line.strip()]
        block_indent = min(non_empty_indents) if non_empty_indents else parent_indent + 1
        stripped_lines = [
            (line[block_indent:] if line.strip() else "") for line in collected
        ]
        if style == "|":
            content = "\n".join(stripped_lines)
        else:
            # Very small folded-scalar implementation: join consecutive
            # non-empty lines with a space, keep blank lines as breaks.
            folded: list[str] = []
            buffer: list[str] = []
            for line in stripped_lines:
                if line.strip():
                    buffer.append(line.strip())
                else:
                    if buffer:
                        folded.append(" ".join(buffer))
                        buffer = []
                    folded.append("")
            if buffer:
                folded.append(" ".join(buffer))
            content = "\n".join(folded)
        if chomp == "-":
            return content.rstrip("\n")
        if chomp == "+":
            return content + ("\n" if collected else "")
        return content.rstrip("\n") + ("\n" if content else "")


def loads(text: str) -> Any:
    """Parse a YAML-subset (or JSON) document into Python objects."""
    if text is None:
        return None
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        # A JSON document is valid YAML and is common for generated overlays.
        try:
            return json.loads(text)
        except Exception:
            pass
    return _Parser(text).parse()
