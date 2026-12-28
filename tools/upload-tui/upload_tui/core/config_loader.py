"""Load layered YAML overlays without third-party YAML dependencies.

Layers are applied by :class:`upload_tui.core.registry.Registry` in this
order: built-in package data, project ``presets/``, then the per-user
``~/.upload-tui`` directory.  Later layers override metadata/templates by id;
custom transforms are appended and may not shadow built-in transform ids.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from .model import (
    CompletionItem,
    FilterAssumption,
    Strategy,
    UploadPayload,
    UploadTemplate,
    UploadTransform,
)
from .utils import parse_escaped_bytes
from .yaml_lite import YamlLiteError, parse_yaml_subset

CONFIG_FILE_NAMES = [
    "transforms.yaml",
    "assumptions.yaml",
    "strategies.yaml",
    "templates.yaml",
    "webshell.yaml",
]


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _as_str_list(value: Any) -> list[str]:
    return [str(item) for item in _as_list(value) if item is not None]


def read_yaml_file(path: Path) -> tuple[Any | None, list[str]]:
    """Read one optional YAML file; missing files are silent, bad files warn."""
    warnings: list[str] = []
    if not path.exists():
        return None, warnings
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        warnings.append(f"无法读取 {path}: {error}")
        return None, warnings
    try:
        return parse_yaml_subset(text), warnings
    except YamlLiteError as error:
        warnings.append(f"跳过格式错误的 {path}: {error}")
        return None, warnings


def extract_entries(document: Any, key: str) -> list[dict[str, Any]]:
    if document is None:
        return []
    if isinstance(document, list):
        return [item for item in document if isinstance(item, dict)]
    if isinstance(document, dict):
        return [item for item in _as_list(document.get(key)) if isinstance(item, dict)]
    return []


def _require(entry: dict[str, Any], key: str) -> str:
    value = entry.get(key)
    if value is None or str(value).strip() == "":
        raise ValueError(f"缺少必填字段 {key}")
    return str(value).strip()


def make_assumption(entry: dict[str, Any]) -> FilterAssumption:
    return FilterAssumption(
        id=_require(entry, "id"),
        name=str(entry.get("name") or entry["id"]),
        recommended_transforms=_as_str_list(entry.get("recommended_transforms")),
        description=str(entry.get("description") or ""),
        conflicts_with=_as_str_list(entry.get("conflicts_with")),
        conflicts_with_transforms=_as_str_list(entry.get("conflicts_with_transforms")),
        conflict_message=str(entry.get("conflict_message") or ""),
    )


def make_strategy(entry: dict[str, Any]) -> Strategy:
    return Strategy(
        id=_require(entry, "id"),
        name=str(entry.get("name") or entry["id"]),
        chain=_as_str_list(entry.get("chain")),
        description=str(entry.get("description") or ""),
        scenario=str(entry.get("scenario") or ""),
        parser_scope=_as_str_list(entry.get("parser_scope")),
        assumption_scope=_as_str_list(entry.get("assumption_scope")),
    )


def make_template(entry: dict[str, Any]) -> UploadTemplate:
    return UploadTemplate(
        id=_require(entry, "id"),
        name=str(entry.get("name") or entry["id"]),
        category=str(entry.get("category") or "custom"),
        template=str(entry.get("template") or ""),
        description=str(entry.get("description") or ""),
        parser_scope=_as_str_list(entry.get("parser_scope")),
        context_scope=_as_str_list(entry.get("context_scope")),
        language_scope=_as_str_list(entry.get("language_scope")),
        assumption_scope=_as_str_list(entry.get("assumption_scope")),
        risk_note=str(entry.get("risk_note") or ""),
        triggers=_as_str_list(entry.get("triggers")),
    )


def make_completion(entry: dict[str, Any]) -> CompletionItem:
    return CompletionItem(
        id=_require(entry, "id"),
        prefix=_require(entry, "prefix"),
        label=str(entry.get("label") or entry.get("prefix")),
        insert=str(entry.get("insert") or ""),
        kind=str(entry.get("kind") or "template"),
        parser_scope=_as_str_list(entry.get("parser_scope")),
        context_scope=_as_str_list(entry.get("context_scope")),
        language_scope=_as_str_list(entry.get("language_scope")),
        assumption_scope=_as_str_list(entry.get("assumption_scope")),
        template_id=str(entry.get("template_id") or ""),
    )


def _apply_ops(payload: UploadPayload, ops: list[dict[str, Any]]) -> UploadPayload:
    current = payload
    for op in ops:
        kind = str(op.get("type") or "")
        if kind == "filename_prefix":
            current = replace(current, filename=str(op.get("value") or "") + current.filename)
        elif kind == "filename_suffix":
            current = replace(current, filename=current.filename + str(op.get("value") or ""))
        elif kind == "filename_replace":
            current = replace(
                current,
                filename=current.filename.replace(
                    str(op.get("old") or ""), str(op.get("new") or "")
                ),
            )
        elif kind == "filename_ext":
            from .utils import replace_extension

            current = replace(
                current,
                filename=replace_extension(current.filename, str(op.get("value") or "")),
            )
        elif kind == "content_prefix":
            current = replace(
                current, content_template=str(op.get("value") or "") + current.content_template
            )
        elif kind == "content_suffix":
            current = replace(
                current, content_template=current.content_template + str(op.get("value") or "")
            )
        elif kind == "content_replace":
            current = replace(
                current,
                content_template=current.content_template.replace(
                    str(op.get("old") or ""), str(op.get("new") or "")
                ),
            )
        elif kind == "content_template_set":
            current = replace(current, content_template=str(op.get("value") or ""))
        elif kind == "content_type_set":
            current = replace(current, content_type=str(op.get("value") or ""))
        elif kind == "magic_prefix":
            current = replace(
                current,
                magic_prefix=parse_escaped_bytes(str(op.get("value") or "")) + current.magic_prefix,
            )
        elif kind == "magic_suffix":
            current = replace(
                current,
                magic_prefix=current.magic_prefix + parse_escaped_bytes(str(op.get("value") or "")),
            )
        elif kind == "notes_append":
            addition = str(op.get("value") or "").strip()
            if addition:
                current = replace(
                    current,
                    notes=(current.notes + " · " + addition).strip(" ·"),
                )
        else:
            raise ValueError(f"不支持的 op.type: {kind!r}")
    return current


_VALID_OPS = {
    "filename_prefix",
    "filename_suffix",
    "filename_replace",
    "filename_ext",
    "content_prefix",
    "content_suffix",
    "content_replace",
    "content_template_set",
    "content_type_set",
    "magic_prefix",
    "magic_suffix",
    "notes_append",
}


def make_custom_transform(entry: dict[str, Any]) -> UploadTransform:
    """Build a safe declarative transform from user YAML.

    Supported ops only rearrange text/bytes fields; they never load code,
    call functions named by the file, or perform I/O.
    """
    transform_id = _require(entry, "id")
    name = str(entry.get("name") or transform_id)
    category = str(entry.get("category") or "custom")
    ops_raw = entry.get("ops")
    if not isinstance(ops_raw, list) or not ops_raw:
        raise ValueError("ops 必须是非空列表")
    ops: list[dict[str, Any]] = []
    for raw in ops_raw:
        if not isinstance(raw, dict):
            raise ValueError("ops 列表中的每一项必须是映射")
        kind = str(raw.get("type") or "")
        if kind not in _VALID_OPS:
            raise ValueError(f"不支持的 op.type: {kind!r}")
        ops.append(raw)

    def apply(payload: UploadPayload) -> UploadPayload:
        return _apply_ops(payload, ops)

    return UploadTransform(
        id=transform_id,
        name=name,
        category=category,
        description=str(entry.get("description") or ""),
        applicable_when=_as_str_list(entry.get("applicable_when")),
        parser_scope=_as_str_list(entry.get("parser_scope")) or ["generic"],
        transform_fn=apply,
        example=str(entry.get("example") or ""),
        risk_note=str(entry.get("risk_note") or "自定义骨架变换；效果需在授权环境验证。"),
        source="custom",
    )
