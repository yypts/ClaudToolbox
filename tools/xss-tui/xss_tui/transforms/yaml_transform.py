"""Declarative transform loaded from transforms.yaml / transforms.json."""

from __future__ import annotations

import base64
import re
import urllib.parse
from typing import Any

from .base import Transform

_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value)
    return (str(value),)


def _regex_flags(flags: Any) -> int:
    if isinstance(flags, int):
        return flags
    result = 0
    for char in str(flags or ""):
        if char == "i":
            result |= re.IGNORECASE
        elif char == "m":
            result |= re.MULTILINE
        elif char == "s":
            result |= re.DOTALL
        elif char == "x":
            result |= re.VERBOSE
    return result


class YamlTransform(Transform):
    """A data-only transform whose operation is one of a fixed safe set."""

    is_extension = True

    def __init__(self, spec: dict[str, Any]) -> None:
        transform_id = str(spec.get("id", "")).strip()
        if not transform_id or not _SAFE_ID.match(transform_id):
            raise ValueError("transform 需要合法 id（字母/数字/._-）")
        name = str(spec.get("name", "")).strip()
        if not name:
            raise ValueError(f"transform {transform_id} 缺少 name")
        operation = spec.get("operation")
        if not isinstance(operation, dict):
            raise ValueError(f"transform {transform_id} 缺少 operation 映射")
        kind = str(operation.get("type", "")).strip().lower()
        if not kind:
            raise ValueError(f"transform {transform_id} 缺少 operation.type")
        self._operation = dict(operation)
        self._kind = kind
        self._apply_impl = self._build_operation(kind, operation, transform_id)

        self.id = transform_id
        self.name = name
        self.category = str(spec.get("category", "custom")).strip() or "custom"
        self.description = str(spec.get("description", ""))
        self.applicable_when = _as_tuple(spec.get("applicable_when"))
        self.context_scope = _as_tuple(spec.get("context_scope"))
        self.browser_scope = _as_tuple(spec.get("browser_scope"))
        self.requires = _as_tuple(spec.get("requires"))
        self.risk_note = str(spec.get("risk_note", "自定义预设仅作语法骨架，请在授权环境中验证。"))
        self.example = str(spec.get("example", ""))
        self.legacy_only = bool(spec.get("legacy_only", False))
        try:
            self.priority = int(spec.get("priority", 55))
        except (TypeError, ValueError):
            self.priority = 55

    def _build_operation(self, kind: str, operation: dict[str, Any], transform_id: str):
        if kind == "replace":
            old = str(operation.get("old", ""))
            new = str(operation.get("new", ""))
            if old == "":
                raise ValueError(f"transform {transform_id}: replace 需要非空 old")
            count = operation.get("count")
            if count is None:
                return lambda payload: payload.replace(old, new)
            count_int = int(count)
            return lambda payload: payload.replace(old, new, count_int)

        if kind in {"regex_replace", "regex"}:
            pattern = str(operation.get("pattern", ""))
            replacement = str(operation.get("replacement", ""))
            if pattern == "":
                raise ValueError(f"transform {transform_id}: regex_replace 需要 pattern")
            flags = _regex_flags(operation.get("flags", ""))
            compiled = re.compile(pattern, flags)

            def regex_apply(payload: str) -> str:
                return compiled.sub(replacement, payload)

            return regex_apply

        if kind == "prefix":
            value = str(operation.get("value", ""))
            return lambda payload: value + payload

        if kind == "suffix":
            value = str(operation.get("value", ""))
            return lambda payload: payload + value

        if kind == "wrap":
            prefix = str(operation.get("prefix", operation.get("value", "")))
            suffix = str(operation.get("suffix", ""))
            return lambda payload: prefix + payload + suffix

        if kind == "template":
            template = str(operation.get("template", ""))
            if "{payload}" not in template:
                raise ValueError(f"transform {transform_id}: template 必须包含 {{payload}}")
            return lambda payload: template.replace("{payload}", payload)

        if kind == "upper":
            return lambda payload: payload.upper()

        if kind == "lower":
            return lambda payload: payload.lower()

        if kind == "html_decimal":
            table = str.maketrans({"&": "&#38;", "<": "&#60;", ">": "&#62;", '"': "&#34;", "'": "&#39;"})
            return lambda payload: payload.translate(table)

        if kind == "html_hex":
            table = str.maketrans({"&": "&#x26;", "<": "&#x3c;", ">": "&#x3e;", '"': "&#x22;", "'": "&#x27;"})
            return lambda payload: payload.translate(table)

        if kind == "url_encode":
            return lambda payload: urllib.parse.quote(payload, safe="")

        if kind == "base64":
            return lambda payload: base64.b64encode(payload.encode("utf-8")).decode("ascii")

        if kind == "strip":
            return lambda payload: "".join(payload.split())

        raise ValueError(f"transform {transform_id}: 不支持的 operation.type={kind!r}")

    def apply(self, payload: str) -> str:
        return self._apply_impl(payload)


__all__ = ["YamlTransform"]
