"""Declarative YAML extensions for per-user obfuscators.

The loader is intentionally not a Python-execution mechanism: a YAML rule may
only fill one of the documented ``wrap`` templates with encoded/derived
versions of the command. No eval, exec, subprocess, or dynamic import is used.
"""

from __future__ import annotations

import shlex
import string
from pathlib import Path
from typing import Any

import yaml

from ..constants import CATEGORY_NAMES, DEFAULT_COMMAND, SHELLS
from ..filters import FILTER_IDS
from .base import ObfuscationError, Obfuscator
from .helpers import (
    ansi_hex_escape,
    ansi_octal_escape,
    ansi_unicode_escape,
    b32encode,
    b64encode,
    gzip_b64encode,
    printf_octal_escape,
    require_single_line_ascii,
    urlsafe_b64encode,
)

_ID_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_")
_FIELD_NAMES = {
    "command", "quoted", "rev", "rot13", "b64", "b64url", "b64x2", "b32",
    "hex", "gzip_b64", "rev_b64", "printf_octal", "ansi_octal", "ansi_hex",
    "ansi_unicode",
}


def _rot13(text: str) -> str:
    out: list[str] = []
    for char in text:
        code = ord(char)
        if 65 <= code <= 90:
            out.append(chr(65 + (code - 65 + 13) % 26))
        elif 97 <= code <= 122:
            out.append(chr(97 + (code - 97 + 13) % 26))
        else:
            out.append(char)
    return "".join(out)


def _fields(command: str) -> dict[str, str]:
    b64 = b64encode(command)
    return {
        "command": command,
        "quoted": shlex.quote(command),
        "rev": command[::-1],
        "rot13": _rot13(command),
        "b64": b64,
        "b64url": urlsafe_b64encode(command),
        "b64x2": b64encode(b64),
        "b32": b32encode(command),
        "hex": command.encode("utf-8").hex(),
        "gzip_b64": gzip_b64encode(command),
        "rev_b64": b64encode(command[::-1]),
        "printf_octal": printf_octal_escape(command),
        "ansi_octal": ansi_octal_escape(command),
        "ansi_hex": ansi_hex_escape(command),
        "ansi_unicode": ansi_unicode_escape(command),
    }


def _template_fields(template: str) -> list[str]:
    formatter = string.Formatter()
    names: list[str] = []
    try:
        parsed = list(formatter.parse(template))
    except ValueError as exc:
        raise ValueError(f"template 花括号不平衡：{exc}") from exc
    for _, field_name, format_spec, conversion in parsed:
        if field_name is None:
            continue
        if field_name not in _FIELD_NAMES:
            raise ValueError(f"未知模板字段 {{{field_name}}}")
        if format_spec or conversion:
            raise ValueError("template 不支持格式说明符或转换符")
        names.append(field_name)
    if not names:
        raise ValueError("template 至少需要一个占位符（例如 {b64} 或 {command}）")
    return names


class YamlObfuscator(Obfuscator):
    """Concrete wrapper instantiated dynamically from YAML entries."""

    template: str = "{command}"
    declared_fields: frozenset[str] = frozenset()

    def obfuscate(self, command: str) -> str:
        if not command.strip():
            raise ObfuscationError("原始命令为空。")
        if {"rev", "rev_b64"} & set(self.declared_fields):
            require_single_line_ascii(command, "rev 自定义编码")
        fields = _fields(command)
        try:
            return self.template.format_map({name: fields[name] for name in self.declared_fields})
        except (KeyError, ValueError) as exc:  # defensive; validated at load time
            raise ObfuscationError(f"自定义模板渲染失败：{exc}") from exc


def _as_str_list(item: dict[str, Any], key: str, *, default: list[str]) -> list[str]:
    value = item.get(key, default)
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(entry, str) for entry in value):
        raise ValueError(f"{key} 必须是字符串列表")
    return list(value)


def _make_obfuscator(item: dict[str, Any]) -> Obfuscator:
    if not isinstance(item, dict):
        raise ValueError("每个 obfuscators 条目必须是映射")
    id_value = item.get("id")
    if not isinstance(id_value, str) or not id_value:
        raise ValueError("缺少字符串字段 id")
    if id_value[0] not in "abcdefghijklmnopqrstuvwxyz" or any(ch not in _ID_CHARS for ch in id_value):
        raise ValueError("id 只允许小写字母、数字、下划线，且以字母开头")
    kind = item.get("kind", "wrap")
    if kind != "wrap":
        raise ValueError("仅支持 kind: wrap")
    template = item.get("template")
    if not isinstance(template, str) or not template:
        raise ValueError("缺少字符串字段 template")
    declared = _template_fields(template)

    name = item.get("name")
    category = item.get("category")
    description = item.get("description")
    if not isinstance(name, str) or not name:
        raise ValueError("缺少字符串字段 name")
    if category not in CATEGORY_NAMES:
        raise ValueError(f"category 必须是以下之一：{', '.join(CATEGORY_NAMES)}")
    if not isinstance(description, str) or not description:
        raise ValueError("缺少字符串字段 description")

    shells = _as_str_list(item, "shell_compatibility", default=list(SHELLS))
    if not shells or any(shell not in SHELLS for shell in shells):
        raise ValueError(f"shell_compatibility 必须是 {SHELLS} 的非空子集")
    applicable = _as_str_list(item, "applicable_when", default=[])
    unknown_filters = [fid for fid in applicable if fid not in FILTER_IDS]
    if unknown_filters:
        raise ValueError(f"applicable_when 含未知过滤器 ID：{unknown_filters}")
    avoid = _as_str_list(item, "avoid_when", default=[])
    unknown_filters = [fid for fid in avoid if fid not in FILTER_IDS]
    if unknown_filters:
        raise ValueError(f"avoid_when 含未知过滤器 ID：{unknown_filters}")
    requires = _as_str_list(item, "requires", default=[])
    ranks_raw = item.get("recommend_ranks", {}) or {}
    if not isinstance(ranks_raw, dict):
        raise ValueError("recommend_ranks 必须是映射")
    ranks: dict[str, int] = {}
    for fid, rank in ranks_raw.items():
        if fid not in FILTER_IDS:
            raise ValueError(f"recommend_ranks 含未知过滤器 ID：{fid}")
        if not isinstance(rank, int) or isinstance(rank, bool):
            raise ValueError("recommend_ranks 的值必须是整数")
        ranks[fid] = rank

    attrs: dict[str, Any] = {
        "__module__": __name__,
        "id": id_value,
        "name": name,
        "category": category,
        "description": description,
        "principle": str(item.get("principle") or description),
        "example": str(item.get("example") or ""),
        "shell_compatibility": shells,
        "applicable_when": applicable,
        "avoid_when": avoid,
        "requires": requires,
        "recommend_ranks": ranks,
        "risk_note": str(item.get("risk_note") or "自定义 YAML 技术：请自行确认目标 Shell 与依赖命令。"),
        "template": template,
        "declared_fields": frozenset(declared),
    }
    custom_cls = type(f"YamlObfuscator_{id_value}", (YamlObfuscator,), attrs)
    instance = custom_cls()
    if not instance.example:
        try:
            instance.example = instance.obfuscate(DEFAULT_COMMAND)
        except ObfuscationError:
            pass
    return instance


def load_yaml_obfuscators(path: Path) -> tuple[list[Obfuscator], list[str]]:
    """Load user extensions. Returns (obfuscators, warnings); never raises."""
    warnings: list[str] = []
    if not path.exists():
        return [], warnings
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        return [], [f"无法读取 {path}: {exc}"]
    except yaml.YAMLError as exc:
        return [], [f"YAML 解析失败 {path}: {exc}"]
    if raw is None:
        return [], warnings
    if isinstance(raw, dict):
        entries = raw.get("obfuscators", [])
    elif isinstance(raw, list):
        entries = raw
    else:
        return [], [f"YAML 顶层必须是映射（含 obfuscators 列表）。"]
    if not isinstance(entries, list):
        return [], ["YAML 的 obfuscators 必须是列表。"]

    loaded: list[Obfuscator] = []
    seen: set[str] = set()
    for index, item in enumerate(entries):
        try:
            obfuscator = _make_obfuscator(item)
        except ValueError as exc:
            label = item.get("id") if isinstance(item, dict) else f"#{index}"
            warnings.append(f"YAML 条目 {label}: {exc}")
            continue
        if obfuscator.id in seen:
            warnings.append(f"YAML 条目 {obfuscator.id}: 文件内重复 id，已忽略。")
            continue
        seen.add(obfuscator.id)
        loaded.append(obfuscator)
    return loaded, warnings
