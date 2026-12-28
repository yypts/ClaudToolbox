"""Declarative custom transforms loaded from user/project YAML."""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import quote

from .base import Transform, tech


def _compile_operation(data: dict[str, Any]):
    op = str(data.get("op", data.get("operation", ""))).strip().lower()
    if op in {"wrap", "prefix_suffix"}:
        prefix = str(data.get("prefix", ""))
        suffix = str(data.get("suffix", ""))
        return lambda text: prefix + text + suffix, f"prefix={prefix!r} suffix={suffix!r}"
    if op == "replace":
        old = data.get("old", data.get("from", data.get("find", "")))
        new = data.get("new", data.get("to", data.get("replace", "")))
        if old is None or str(old) == "":
            raise ValueError("replace transform requires non-empty 'old'/'from'")
        old_text, new_text = str(old), str(new)
        return lambda text: text.replace(old_text, new_text), f"{old_text!r} → {new_text!r}"
    if op in {"regex", "regex_replace"}:
        pattern = data.get("pattern")
        if not pattern:
            raise ValueError("regex transform requires 'pattern'")
        compiled = re.compile(str(pattern), re.MULTILINE)
        replacement = str(data.get("replacement", data.get("replace", data.get("new", ""))))
        count = int(data.get("count", 0))
        return (
            lambda text: compiled.sub(replacement, text, count=count),
            f"/{pattern}/ → {replacement!r}",
        )
    if op == "prefix":
        prefix = str(data.get("prefix", ""))
        return lambda text: prefix + text, f"prefix {prefix!r}"
    if op == "suffix":
        suffix = str(data.get("suffix", ""))
        return lambda text: text + suffix, f"suffix {suffix!r}"
    if op in {"urlencode", "url_encode"}:
        return lambda text: quote(text, safe=""), "一次 URL 百分号编码"
    if op in {"base64", "base64_encode"}:
        return (
            lambda text: "{BASE64:"
            + base64.b64encode(text.encode("utf-8")).decode("ascii")
            + "}",
            "Base64 数据占位",
        )
    if op == "lower":
        return lambda text: text.lower(), "ASCII/Unicode 小写化"
    if op == "upper":
        return lambda text: text.upper(), "ASCII/Unicode 大写化"
    raise ValueError(f"unsupported custom transform op {op!r}")


def make_custom_transform(data: dict[str, Any]) -> Transform:
    if not isinstance(data, dict):
        raise ValueError("custom transform entry must be a mapping")
    tech_id = str(data.get("id", "")).strip()
    name = str(data.get("name", "")).strip()
    if not tech_id or not name:
        raise ValueError("custom transform requires 'id' and 'name'")
    func, summary = _compile_operation(data)
    class_name = "Custom_" + re.sub(r"[^A-Za-z0-9]", "_", tech_id)
    if class_name[7:8].isdigit():
        class_name = "CustomT_" + class_name[7:]
    example = str(data.get("example", ""))
    if not example:
        sample = str(data.get("sample", "{{7*7}}"))
        try:
            example = f"{sample} → {func(sample)}"
        except Exception:  # pragma: no cover - defensive for bad user config
            example = summary
    return tech(
        class_name,
        tech_id=tech_id,
        name=name,
        category=str(data.get("category", "F · 自定义")),
        description=str(data.get("description", f"自定义变形：{summary}")),
        func=func,
        applicable_when=str(data.get("applicable_when", "自定义配置的适用条件；请自行核对语义")),
        engine_scope=data.get("engine_scope", ("*",)),
        context_scope=data.get("context_scope", ("*",)),
        requires=data.get("requires", ()),
        risk_note=str(data.get("risk_note", "自定义变换：请确认语义等价性、沙箱限制与授权范围后再使用。")),
        example=example[:500],
        tags=data.get("tags", ()),
        source="custom",
    )


__all__ = ["make_custom_transform"]
