"""Load user-supplied declarative transforms from YAML.

Custom transforms are data, not code: they use a small allow-list of string
operations and never execute arbitrary Python.  Nothing is resolved or sent.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

from .catalog import CATEGORY_LABELS
from .transforms.base import Transform
from .yaml_lite import YamlLiteError, parse_yaml_subset

DEFAULT_CUSTOM_PATH = Path.home() / ".ssrf-tui" / "transforms.yaml"
_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_ALLOWED_OPS = {"regex", "replace", "prefix", "suffix", "template"}
_ALLOWED_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}


class CustomTransformError(ValueError):
    """A single custom transform entry is invalid."""


class CustomTransform(Transform):
    """A Transform whose behaviour is described by an allow-listed operation."""

    is_custom = True

    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self.id = spec["id"]
        self.name = spec["name"]
        self.category = spec.get("category") or "custom"
        if self.category not in CATEGORY_LABELS:
            self.category = "custom"
        self.description = spec.get("description") or "自定义 Transform（来自 transforms.yaml）"
        self.applicable_when = list(spec.get("applicable_when") or [])
        self.protocol_scope = list(spec.get("protocol_scope") or ["http", "https"])
        self.output_protocols = list(spec.get("output_protocols") or ["preserve"])
        self.risk_note = spec.get("risk_note") or "自定义技术：仅在授权测试中使用，并自行确认解析器行为。"
        self.blocked_by = list(spec.get("blocked_by") or [])
        self.hint_only = bool(spec.get("hint_only", False))
        self.example = spec.get("example") or ""
        self.operation: dict[str, Any] = dict(spec["operation"])
        self._compiled: re.Pattern[str] | None = None
        self._validate_operation()

    def _validate_operation(self) -> None:
        operation = self.operation
        kind = operation.get("op")
        if kind not in _ALLOWED_OPS:
            raise CustomTransformError(
                f"operation.op 必须是 {sorted(_ALLOWED_OPS)} 之一，实际为 {kind!r}"
            )
        if kind == "regex":
            pattern = operation.get("pattern")
            replacement = operation.get("replacement")
            if not isinstance(pattern, str) or not isinstance(replacement, str):
                raise CustomTransformError("regex 操作需要字符串 pattern 与 replacement")
            flags_text = str(operation.get("flags") or "")
            flags = 0
            for char in flags_text:
                if char not in _ALLOWED_FLAGS:
                    raise CustomTransformError(f"regex flags 只支持 i/m/s，实际为 {flags_text!r}")
                flags |= _ALLOWED_FLAGS[char]
            try:
                self._compiled = re.compile(pattern, flags)
            except re.error as error:
                raise CustomTransformError(f"regex pattern 无法编译: {error}") from error
            count = operation.get("count", 0)
            if not isinstance(count, int) or count < 0:
                raise CustomTransformError("regex count 必须是非负整数（0 表示全部替换）")
        elif kind == "replace":
            if not isinstance(operation.get("old"), str) or not isinstance(operation.get("new"), str):
                raise CustomTransformError("replace 操作需要字符串 old 与 new")
            if operation.get("old") == "":
                raise CustomTransformError("replace.old 不能为空")
        elif kind in ("prefix", "suffix"):
            if not isinstance(operation.get("value"), str):
                raise CustomTransformError(f"{kind} 操作需要字符串 value")
        elif kind == "template":
            if not isinstance(operation.get("template"), str):
                raise CustomTransformError("template 操作需要字符串 template，且可包含 {target}")

    def apply(self, target: str) -> str:
        operation = self.operation
        kind = operation["op"]
        if kind == "regex":
            assert self._compiled is not None
            return self._compiled.sub(operation["replacement"], target, count=int(operation.get("count", 0)))
        if kind == "replace":
            count = operation.get("count", -1)
            if not isinstance(count, int):
                count = -1
            if count < 0:
                return target.replace(operation["old"], operation["new"])
            return target.replace(operation["old"], operation["new"], count)
        if kind == "prefix":
            return operation["value"] + target
        if kind == "suffix":
            return target + operation["value"]
        if kind == "template":
            return operation["template"].replace("{target}", target)
        raise CustomTransformError(f"不支持的操作: {kind}")  # pragma: no cover - guarded above


def _string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise CustomTransformError(f"{field} 必须是字符串列表")
    return list(value)


def _normalise_entry(entry: Any, index: int) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise CustomTransformError(f"第 {index + 1} 个 transform 不是映射")
    identifier = entry.get("id")
    if not isinstance(identifier, str) or not _ID_RE.match(identifier):
        raise CustomTransformError(
            f"第 {index + 1} 个 transform 的 id 非法；需匹配 ^[a-z][a-z0-9_]{{1,63}}$"
        )
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise CustomTransformError(f"transform {identifier}: 缺少 name")
    operation = entry.get("operation")
    if not isinstance(operation, dict):
        raise CustomTransformError(f"transform {identifier}: 缺少 operation 映射")
    spec = dict(entry)
    spec["id"] = identifier
    spec["name"] = name.strip()
    spec["operation"] = operation
    spec["applicable_when"] = _string_list(entry.get("applicable_when"), "applicable_when")
    spec["protocol_scope"] = _string_list(entry.get("protocol_scope"), "protocol_scope") or ["http", "https"]
    spec["output_protocols"] = _string_list(entry.get("output_protocols"), "output_protocols") or ["preserve"]
    spec["blocked_by"] = _string_list(entry.get("blocked_by"), "blocked_by")
    return spec


def load_custom_transforms(
    path: Path | None = None,
) -> tuple[list[CustomTransform], list[str]]:
    """Return ``(transforms, warnings)``; a missing file is not an error."""

    file_path = Path(path) if path is not None else DEFAULT_CUSTOM_PATH
    if not file_path.exists():
        return [], []
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as error:
        return [], [f"无法读取 {file_path}: {error}"]
    try:
        document = parse_yaml_subset(raw)
    except (YamlLiteError, ValueError, TypeError) as error:
        return [], [f"自定义 transforms 文件解析失败 ({file_path}): {error}"]

    entries: Any
    if isinstance(document, dict):
        entries = document.get("transforms", [])
    else:
        entries = document
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        return [], [f"自定义 transforms 文件中的 transforms 必须是列表 ({file_path})"]

    transforms: list[CustomTransform] = []
    warnings: list[str] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        try:
            spec = _normalise_entry(entry, index)
            if spec["id"] in seen:
                raise CustomTransformError(f"重复的自定义 id: {spec['id']}")
            transform = CustomTransform(spec)
            seen.add(transform.id)
            transforms.append(transform)
        except (CustomTransformError, ValueError, TypeError) as error:
            warnings.append(f"跳过自定义 transform #{index + 1}: {error}")
    return transforms, warnings


def iter_custom_ids(transforms: Iterable[CustomTransform]) -> Iterable[str]:
    return (transform.id for transform in transforms)
