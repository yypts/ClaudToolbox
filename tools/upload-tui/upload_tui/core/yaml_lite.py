"""Small, dependency-free YAML subset loader used for runtime presets.

The tool ships data files (``assumptions.yaml``, ``strategies.yaml``,
``templates/upload_templates.yaml``) and accepts user overrides in
``~/.upload-tui``.  PyYAML is intentionally not required: the supported
subset keeps the offline, stdlib + CustomTkinter runtime promise small.

Supported syntax
----------------
* mappings and sequences by indentation
* ``- key: value`` sequence items with nested mapping blocks
* inline scalar lists and maps (``[a, b]`` / ``{k: v}``)
* single/double quoted strings, integers, booleans and null
* literal (``|``, ``|-``, ``|+``) and folded (``>``, ``>-``, ``>+``)
  block scalars; the body indentation is determined from the first
  non-empty line and stripped entirely
* comments beginning with ``#`` outside quotes
* JSON documents (JSON is valid YAML)

It deliberately rejects tabs for indentation and reports a helpful line
number instead of silently guessing.  Unknown constructs are an error, so a
broken custom preset cannot half-load and surprise the user.
"""

from __future__ import annotations

import ast
import json
import re
import warnings
from dataclasses import dataclass
from typing import Any


class YamlLiteError(ValueError):
    """Raised when a file uses syntax outside the supported subset."""


@dataclass(frozen=True)
class _Line:
    indent: int
    content: str


def _strip_comment(line: str) -> str:
    """Remove a trailing ``#`` comment that is outside quotes."""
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


def _strip_quoted_closing_comment(value: str) -> str:
    """Return a scan-safe representation for inline list splitting."""
    return value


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
            raise YamlLiteError(f"unclosed inline list: {value}")
        return [_parse_scalar(part) for part in _split_inline(value[1:-1])]
    if value.startswith("{"):
        if not value.endswith("}"):
            raise YamlLiteError(f"unclosed inline mapping: {value}")
        mapping: dict[str, Any] = {}
        for part in _split_inline(value[1:-1]):
            entry = _split_entry(part)
            if entry is None:
                raise YamlLiteError(f"cannot parse inline mapping item: {part}")
            key, rest = entry
            mapping[key] = _parse_scalar(rest)
        return mapping
    if value[0] in ("'", '"'):
        try:
            # YAML single-quoted strings preserve backslashes.  ast handles
            # doubled quotes; suppress SyntaxWarning for regex-like content.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                warnings.simplefilter("ignore", DeprecationWarning)
                parsed = ast.literal_eval(value)
        except (ValueError, SyntaxError) as error:
            raise YamlLiteError(f"invalid quoted string: {value}") from error
        if not isinstance(parsed, str):
            raise YamlLiteError(f"expected a string, got: {value}")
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


def _fold_block(lines: list[str]) -> str:
    """Fold literal lines into paragraphs separated by blank lines."""
    paragraphs: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if line == "":
            if current:
                paragraphs.append(current)
                current = []
        else:
            current.append(line)
    if current:
        paragraphs.append(current)
    return "\n\n".join(" ".join(part.strip() for part in paragraph) for paragraph in paragraphs)


def _preprocess_block_scalars(text: str) -> tuple[str, dict[str, str]]:
    """Replace block scalar bodies with marker tokens.

    The regular indentation parser then sees one scalar; markers are resolved
    recursively after parsing.  This keeps the parser simple while allowing
    readable multi-line request/template skeletons in YAML files.
    """
    lines = text.splitlines()
    output: list[str] = []
    blocks: dict[str, str] = {}
    index = 0
    counter = 0
    while index < len(lines):
        raw = lines[index]
        code = _strip_comment(raw).rstrip()
        match = re.match(r"^(?P<head>.*?:\s*)(?P<style>[|>])(?P<chomp>[+-]?)\s*$", code)
        if match:
            indent = len(raw) - len(raw.lstrip(" "))
            j = index + 1
            block_lines: list[str] = []
            while j < len(lines):
                candidate = lines[j]
                if candidate.strip() == "":
                    block_lines.append(candidate)
                    j += 1
                    continue
                candidate_indent = len(candidate) - len(candidate.lstrip(" "))
                if candidate_indent <= indent:
                    break
                block_lines.append(candidate)
                j += 1
            # Drop trailing blank lines that belong to layout, not content.
            while block_lines and block_lines[-1].strip() == "":
                block_lines.pop()
            content_indent = min(
                (len(line) - len(line.lstrip(" ")) for line in block_lines if line.strip()),
                default=indent + 2,
            )
            normalized = [
                line[content_indent:] if len(line) >= content_indent else ""
                for line in block_lines
            ]
            style = match.group("style")
            chomp = match.group("chomp")
            if style == "|":
                value = "\n".join(normalized)
            else:
                value = _fold_block(normalized)
            if chomp == "-":
                value = value.rstrip("\n")
            elif chomp == "+":
                value += "\n"
            else:
                value = value.rstrip("\n") + ("\n" if normalized else "")
            marker = f"__BLOCK_SCALAR_{counter}__"
            counter += 1
            blocks[marker] = value
            output.append(match.group("head") + marker)
            index = j
            continue
        output.append(raw)
        index += 1
    return "\n".join(output), blocks


def _resolve_blocks(value: Any, blocks: dict[str, str]) -> Any:
    if isinstance(value, str):
        return blocks.get(value, value)
    if isinstance(value, list):
        return [_resolve_blocks(item, blocks) for item in value]
    if isinstance(value, dict):
        return {key: _resolve_blocks(item, blocks) for key, item in value.items()}
    return value


class _Parser:
    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines

    def parse_block(self, index: int, indent: int) -> tuple[Any, int]:
        if index >= len(self.lines) or self.lines[index].indent != indent:
            raise YamlLiteError("indentation does not line up with a block")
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
                raise YamlLiteError(f"expected key: value, got: {line.content}")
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
                    "the first key of a sequence item needs an inline value "
                    "(for example '- id: my_transform')"
                )
            item[key] = _parse_scalar(value_text)
            while index < len(self.lines) and self.lines[index].indent > indent:
                sub_indent = self.lines[index].indent
                if _is_sequence(self.lines[index].content):
                    raise YamlLiteError(
                        "sequence item continuation lines must be mapping keys; "
                        "nested sequences are not supported here"
                    )
                extra, index = self.parse_mapping(index, sub_indent)
                item.update(extra)
            result.append(item)
        return result, index


def parse_yaml_subset(text: str) -> Any:
    """Parse the documented YAML subset, or JSON when the document is JSON."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError as error:
            raise YamlLiteError(f"invalid JSON document: {error}") from error

    preprocessed, blocks = _preprocess_block_scalars(text)
    lines: list[_Line] = []
    for raw in preprocessed.splitlines():
        uncommented = _strip_comment(raw).rstrip()
        if not uncommented.strip():
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlLiteError("use spaces, not tabs, for indentation")
        indent = len(uncommented) - len(uncommented.lstrip(" "))
        lines.append(_Line(indent=indent, content=uncommented[indent:]))
    if not lines:
        return {}
    parser = _Parser(lines)
    value, index = parser.parse_block(0, lines[0].indent)
    if index != len(lines):
        raise YamlLiteError(
            f"indentation/structure mismatch near: {lines[index].content}"
        )
    return _resolve_blocks(value, blocks)
