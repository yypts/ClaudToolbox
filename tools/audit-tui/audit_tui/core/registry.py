"""Data-driven rule registry for entries, sinks, sanitizers and taint sources.

Rule priority (low to high): built-in package YAML, project
``.audit-tui/rules``, ``~/.audit-tui/rules``, additional ``rule_paths`` from
``config.yaml``.  Layers replace rules with the same id and append new ids.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..parser.base import short
from .config import Config

RULE_FILES = {
    "entry": "entries.yaml",
    "sink": "sinks.yaml",
    "sanitizer": "sanitizers.yaml",
    "source": "sources.yaml",
}
MAX_RULE_FILE_SIZE = 1_000_000


@dataclass
class EntryRule:
    id: str
    languages: list[str]
    kind: str
    framework: str
    pattern: str
    route_template: str = "{method_upper} {route}"
    handler_mode: str = "same_line"
    confidence: str = "medium"
    notes: str = ""
    handler_group: str = "handler"
    route_group: str = "route"
    method_group: str = "method"
    enabled: bool = True
    origin: str = "builtin"


@dataclass
class SinkRule:
    id: str
    languages: list[str]
    category: str
    severity: str
    names: list[str] = field(default_factory=list)
    expressions: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)
    receivers: list[str] = field(default_factory=list)
    arg_patterns: list[str] = field(default_factory=list)
    nonliteral_arg: bool = False
    skip_if_first_arg_function: bool = False
    first_arg_must_be_string: bool = False
    literal_severity: str = ""
    notes: str = ""
    enabled: bool = True
    origin: str = "builtin"


@dataclass
class SanitizerRule:
    id: str
    name: str
    languages: list[str]
    patterns: list[str]
    neutralizes: list[str]
    confidence: str = "medium"
    notes: str = ""
    enabled: bool = True
    origin: str = "builtin"


@dataclass
class SourceRule:
    id: str
    languages: list[str]
    kind: str
    pattern: str
    notes: str = ""
    enabled: bool = True
    origin: str = "builtin"


def _language_list(value: Any) -> list[str]:
    if value is None:
        return ["*"]
    if isinstance(value, str):
        parts = [item.strip() for item in value.replace(",", " ").split() if item.strip()]
    elif isinstance(value, (list, tuple)):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        return ["*"]
    return [item for item in parts if item] or ["*"]


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item).strip()]
    return [str(value)]


def _rules_from_file(path: Path, key: str) -> list[dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return []
    if path.stat().st_size > MAX_RULE_FILE_SIZE:
        raise ValueError(f"规则文件过大（>{MAX_RULE_FILE_SIZE} 字节）")
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        raw = payload.get("rules", payload.get(key, []))
        items = raw if isinstance(raw, list) else []
    else:
        return []
    return [item for item in items if isinstance(item, dict)]


class RuleRegistry:
    def __init__(self, config: Config | None = None, project_root: str | Path | None = None) -> None:
        self.config = config or Config()
        self.project_root = Path(project_root).expanduser().resolve() if project_root else None
        self.entries: list[EntryRule] = []
        self.sinks: list[SinkRule] = []
        self.sanitizers: list[SanitizerRule] = []
        self.sources: list[SourceRule] = []
        self.errors: list[str] = []
        self.layer_dirs: list[Path] = []
        self._load_all()

    # ------------------------------------------------------------------ paths
    def _layer_dirs(self) -> list[tuple[str, Path]]:
        package_rules = Path(__file__).resolve().parent.parent / "rules"
        layers: list[tuple[str, Path]] = [("builtin", package_rules)]
        if self.project_root is not None:
            layers.append(("project", self.project_root / ".audit-tui" / "rules"))
        layers.append(("user", self.config.user_rules_dir))
        for index, raw in enumerate(self.config.rule_paths):
            layers.append((f"config:{index + 1}", Path(raw).expanduser()))
        return layers

    def _load_all(self) -> None:
        merged: dict[str, dict[str, dict[str, Any]]] = {
            "entry": {},
            "sink": {},
            "sanitizer": {},
            "source": {},
        }
        for origin, directory in self._layer_dirs():
            self.layer_dirs.append(directory)
            for kind, filename in RULE_FILES.items():
                path = directory / filename
                if not path.is_file():
                    continue
                try:
                    items = _rules_from_file(path, kind)
                except (OSError, ValueError, yaml.YAMLError) as exc:
                    self.errors.append(f"{origin} {filename}: {exc}")
                    continue
                for item in items:
                    rule_id = str(item.get("id", "")).strip()
                    if not rule_id:
                        self.errors.append(f"{origin} {filename}: 缺少规则 id，已跳过")
                        continue
                    item = dict(item)
                    item["_origin"] = origin
                    # Re-insert so a later layer replaces while keeping order.
                    merged[kind].pop(rule_id, None)
                    merged[kind][rule_id] = item
        self.entries = self._build(self._entry_rule, merged["entry"], "entries.yaml")
        self.sinks = self._build(self._sink_rule, merged["sink"], "sinks.yaml")
        self.sanitizers = self._build(
            self._sanitizer_rule, merged["sanitizer"], "sanitizers.yaml"
        )
        self.sources = self._build(self._source_rule, merged["source"], "sources.yaml")

    def _build(self, factory, items: dict[str, dict[str, Any]], filename: str):
        result = []
        for rule_id, item in items.items():
            try:
                rule = factory(rule_id, item)
            except (TypeError, ValueError, KeyError) as exc:
                self.errors.append(f"{filename} [{rule_id}]: {exc}")
                continue
            if getattr(rule, "enabled", True):
                result.append(rule)
        return result

    def _base(self, rule_id: str, item: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": rule_id,
            "languages": _language_list(item.get("languages", item.get("language"))),
            "origin": str(item.get("_origin", "builtin")),
            "enabled": item.get("enabled", True) is not False,
        }

    def _entry_rule(self, rule_id: str, item: dict[str, Any]) -> EntryRule:
        common = self._base(rule_id, item)
        pattern = str(item.get("pattern", "")).strip()
        if not pattern:
            raise ValueError("入口规则缺少 pattern")
        handler_mode = str(item.get("handler_mode", "same_line"))
        if handler_mode not in {"same_line", "next_definition"}:
            raise ValueError("handler_mode 只能是 same_line 或 next_definition")
        confidence = str(item.get("confidence", "medium"))
        if confidence not in {"high", "medium", "low"}:
            confidence = "medium"
        return EntryRule(
            id=rule_id,
            languages=common["languages"],
            kind=str(item.get("kind", "http_route")),
            framework=str(item.get("framework", "custom")),
            pattern=pattern,
            route_template=str(item.get("route_template", "{method_upper} {route}")),
            handler_mode=handler_mode,
            confidence=confidence,
            notes=str(item.get("notes", "")),
            handler_group=str(item.get("handler_group", "handler")),
            route_group=str(item.get("route_group", "route")),
            method_group=str(item.get("method_group", "method")),
            enabled=common["enabled"],
            origin=common["origin"],
        )

    def _sink_rule(self, rule_id: str, item: dict[str, Any]) -> SinkRule:
        common = self._base(rule_id, item)
        category = str(item.get("category", "")).strip()
        if not category:
            raise ValueError("sink 规则缺少 category")
        severity = str(item.get("severity", "high"))
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "high"
        names = _string_list(item.get("names", item.get("name_patterns")))
        expressions = _string_list(
            item.get("expressions", item.get("expression_patterns"))
        )
        if not names and not expressions:
            raise ValueError("sink 规则需要 names 或 expressions")
        return SinkRule(
            id=rule_id,
            languages=common["languages"],
            category=category,
            severity=severity,
            names=names,
            expressions=expressions,
            modules=_string_list(item.get("modules", item.get("module_patterns"))),
            receivers=_string_list(item.get("receivers", item.get("receiver_patterns"))),
            arg_patterns=_string_list(item.get("arg_patterns")),
            nonliteral_arg=bool(item.get("nonliteral_arg", False)),
            skip_if_first_arg_function=bool(item.get("skip_if_first_arg_function", False)),
            first_arg_must_be_string=bool(item.get("first_arg_must_be_string", False)),
            literal_severity=str(item.get("literal_severity", "")),
            notes=str(item.get("notes", "")),
            enabled=common["enabled"],
            origin=common["origin"],
        )

    def _sanitizer_rule(self, rule_id: str, item: dict[str, Any]) -> SanitizerRule:
        common = self._base(rule_id, item)
        name = str(item.get("name", rule_id))
        patterns = _string_list(item.get("patterns", item.get("pattern")))
        if not patterns:
            raise ValueError("sanitizer 规则缺少 patterns")
        neutralizes = _string_list(item.get("neutralizes"))
        return SanitizerRule(
            id=rule_id,
            name=name,
            languages=common["languages"],
            patterns=patterns,
            neutralizes=neutralizes,
            confidence=str(item.get("confidence", "medium")),
            notes=str(item.get("notes", "")),
            enabled=common["enabled"],
            origin=common["origin"],
        )

    def _source_rule(self, rule_id: str, item: dict[str, Any]) -> SourceRule:
        common = self._base(rule_id, item)
        pattern = str(item.get("pattern", "")).strip()
        if not pattern:
            raise ValueError("source 规则缺少 pattern")
        return SourceRule(
            id=rule_id,
            languages=common["languages"],
            kind=str(item.get("kind", "http_param")),
            pattern=pattern,
            notes=str(item.get("notes", "")),
            enabled=common["enabled"],
            origin=common["origin"],
        )

    # ---------------------------------------------------------------- queries
    def language_match(self, languages: list[str], language: str) -> bool:
        return "*" in languages or "all" in languages or language in languages

    def entries_for(self, language: str) -> list[EntryRule]:
        return [rule for rule in self.entries if self.language_match(rule.languages, language)]

    def sinks_for(self, language: str) -> list[SinkRule]:
        return [rule for rule in self.sinks if self.language_match(rule.languages, language)]

    def sanitizers_for(self, language: str) -> list[SanitizerRule]:
        return [
            rule
            for rule in self.sanitizers
            if self.language_match(rule.languages, language)
        ]

    def sources_for(self, language: str) -> list[SourceRule]:
        return [rule for rule in self.sources if self.language_match(rule.languages, language)]

    def rule_rows(self) -> list[tuple[str, str, str, str, str]]:
        """Rows for the read-only rule quick reference: kind, id, langs, origin, detail."""

        rows: list[tuple[str, str, str, str, str]] = []
        for rule in self.entries:
            rows.append(
                (
                    "入口",
                    rule.id,
                    ",".join(rule.languages),
                    rule.origin,
                    f"{rule.kind}/{rule.framework}  {rule.pattern}",
                )
            )
        for rule in self.sinks:
            rows.append(
                (
                    "Sink",
                    rule.id,
                    ",".join(rule.languages),
                    rule.origin,
                    f"{rule.category}/{rule.severity}  "
                    + (" ".join(rule.names + rule.expressions)),
                )
            )
        for rule in self.sanitizers:
            rows.append(
                (
                    "净化",
                    rule.id,
                    ",".join(rule.languages),
                    rule.origin,
                    f"{rule.name} → {', '.join(rule.neutralizes)}",
                )
            )
        for rule in self.sources:
            rows.append(
                (
                    "源",
                    rule.id,
                    ",".join(rule.languages),
                    rule.origin,
                    f"{rule.kind}  {short(rule.pattern, 100)}",
                )
            )
        return rows
