"""Plugin registry: collects built-ins and layered YAML/JSON presets."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .browsers import BrowserProfile, load_builtin_browsers
from .csp_catalog import (
    CharsetHint,
    CspHint,
    HeaderHint,
    WafCategory,
    load_charset_hints,
    load_csp_hints,
    load_header_hints,
    load_waf_categories,
)
from .contexts import ContextProfile, DeclarativeContext, load_builtin_contexts
from .encoders import CODECS
from .events_catalog import CATEGORY_LABELS as EVENT_CATEGORY_LABELS
from .events_catalog import CATEGORY_ORDER as EVENT_CATEGORY_ORDER
from .events_catalog import EventPreset, load_events
from .filters_catalog import FilterAssumption, load_filters
from .mxss_catalog import MxssSkeleton, load_mxss_skeletons
from .params import PARAM_MODES, ParamMode
from .protocols_catalog import ProtocolPreset, load_protocols
from .sinks_catalog import (
    HintEntry,
    SinkEntry,
    load_clobbering_hints,
    load_framework_hints,
    load_sinks,
)
from .strategies_catalog import StrategyPreset, load_strategies
from .templates_catalog import (
    CATEGORY_LABELS as TEMPLATE_CATEGORY_LABELS,
)
from .templates_catalog import (
    CATEGORY_ORDER as TEMPLATE_CATEGORY_ORDER,
)
from .templates_catalog import PayloadTemplate, load_templates
from .transforms import CATEGORY_LABELS as TRANSFORM_CATEGORY_LABELS
from .transforms import CATEGORY_ORDER as TRANSFORM_CATEGORY_ORDER
from .transforms import builtin_transform_classes
from .transforms.base import Transform
from .transforms.yaml_transform import YamlTransform
from .yaml_lite import PresetFormatError, extract_rows, load_preset_file

PRESET_FILES = (
    ("contexts.yaml", "contexts"),
    ("browsers.yaml", "browsers"),
    ("transforms.yaml", "transforms"),
    ("events.yaml", "events"),
    ("protocols.yaml", "protocols"),
    ("templates.yaml", "templates"),
    ("strategies.yaml", "strategies"),
    ("sinks.yaml", "sinks"),
    ("mxss.yaml", "mxss"),
    ("filters.yaml", "filters"),
    ("csp.yaml", "csp"),
)

_CONTEXT_TEXT_FIELDS = (
    "name",
    "short_name",
    "category",
    "description",
    "probe_skeleton",
    "close_method",
    "recommended_encoding",
    "pitfalls",
    "escape_label",
    "probe_alt",
    "wrapper_prefix",
    "wrapper_suffix",
)
_BROWSER_TEXT_FIELDS = (
    "name",
    "engine",
    "short_summary",
    "parser_notes",
    "javascript_note",
    "data_note",
    "srcdoc_note",
    "sandbox_note",
    "base_note",
)
_BROWSER_LIST_FIELDS = (
    "supported_vectors",
    "deprecated_vectors",
    "encoding_quirks",
    "dom_sink_notes",
)
_CONTEXT_BEHAVIOR_FIELDS = (
    "wrapper_prefix",
    "wrapper_suffix",
    "native_prefixes",
    "issue_when_contains",
    "issue_when_prefix",
)


@dataclass(frozen=True)
class PresetIssue:
    source: str
    message: str
    level: str = "warning"

    def __str__(self) -> str:
        return f"[{self.level}] {self.source}: {self.message}"


class Registry:
    """All presets and plugins visible to the app at one launch."""

    def __init__(self) -> None:
        self.contexts: dict[str, ContextProfile] = {
            context.id: context for context in load_builtin_contexts()
        }
        self.browsers: dict[str, BrowserProfile] = {
            browser.id: browser for browser in load_builtin_browsers()
        }
        self.transforms: dict[str, Transform] = {}
        self.transform_order: list[str] = []
        self.events: list[EventPreset] = load_events()
        self.protocols: list[ProtocolPreset] = load_protocols()
        self.templates: list[PayloadTemplate] = load_templates()
        self.strategies: list[StrategyPreset] = load_strategies()
        self.filters: list[FilterAssumption] = load_filters()
        self.sinks: list[SinkEntry] = load_sinks()
        self.clobbering: list[HintEntry] = load_clobbering_hints()
        self.framework_hints: list[HintEntry] = load_framework_hints()
        self.mxss: list[MxssSkeleton] = load_mxss_skeletons()
        self.csp: list[CspHint] = load_csp_hints()
        self.waf_categories: list[WafCategory] = load_waf_categories()
        self.headers: list[HeaderHint] = load_header_hints()
        self.charsets: list[CharsetHint] = load_charset_hints()
        self.param_modes: list[ParamMode] = list(PARAM_MODES)
        self.codecs = CODECS
        for transform_cls in builtin_transform_classes():
            self._register_transform(transform_cls(), override=False)
        self.issues: list[PresetIssue] = []
        self.loaded_files: list[Path] = []
        self._validated = False

    # -- transform indexing -------------------------------------------------
    def _register_transform(self, transform: Transform, *, override: bool) -> None:
        if not transform.id:
            raise ValueError("transform 缺少 id")
        if transform.id in self.transforms:
            if not override:
                raise ValueError(f"重复的 transform id: {transform.id}")
            index = self.transform_order.index(transform.id)
            self.transform_order[index] = transform.id
        else:
            self.transform_order.append(transform.id)
        self.transforms[transform.id] = transform

    @property
    def transform_list(self) -> list[Transform]:
        return [self.transforms[transform_id] for transform_id in self.transform_order]

    def transforms_by_category(self, category: str) -> list[Transform]:
        return [t for t in self.transform_list if t.category == category]

    def transform_categories(self) -> list[tuple[str, str]]:
        seen: list[str] = []
        for category in TRANSFORM_CATEGORY_ORDER:
            if any(t.category == category for t in self.transforms.values()):
                seen.append(category)
        for transform in self.transform_list:
            if transform.category not in seen:
                seen.append(transform.category)
        return [
            (category, TRANSFORM_CATEGORY_LABELS.get(category, category))
            for category in seen
        ]

    # -- property helpers ----------------------------------------------------
    @property
    def contexts_list(self) -> list[ContextProfile]:
        return list(self.contexts.values())

    @property
    def browsers_list(self) -> list[BrowserProfile]:
        return list(self.browsers.values())

    @property
    def filters_list(self) -> list[FilterAssumption]:
        return list(self.filters)

    def events_by_category(self) -> list[tuple[str, str, list[EventPreset]]]:
        groups: list[tuple[str, str, list[EventPreset]]] = []
        known: dict[str, list[EventPreset]] = {}
        for event in self.events:
            known.setdefault(event.category, []).append(event)
        for category in EVENT_CATEGORY_ORDER:
            if category in known:
                groups.append(
                    (
                        category,
                        EVENT_CATEGORY_LABELS.get(category, category),
                        known.pop(category),
                    )
                )
        for category, events in known.items():
            groups.append((category, events[0].category_label, events))
        return groups

    def templates_by_category(self) -> list[tuple[str, str, list[PayloadTemplate]]]:
        groups: list[tuple[str, str, list[PayloadTemplate]]] = []
        known: dict[str, list[PayloadTemplate]] = {}
        for template in self.templates:
            known.setdefault(template.category, []).append(template)
        for category in TEMPLATE_CATEGORY_ORDER:
            if category in known:
                groups.append(
                    (
                        category,
                        TEMPLATE_CATEGORY_LABELS.get(category, category),
                        known.pop(category),
                    )
                )
        for category, templates in known.items():
            groups.append((category, templates[0].category_label, templates))
        return groups

    def filters_by_category(self) -> list[tuple[str, list[FilterAssumption]]]:
        order: list[str] = []
        buckets: dict[str, list[FilterAssumption]] = {}
        for item in self.filters:
            if item.category not in buckets:
                order.append(item.category)
                buckets[item.category] = []
            buckets[item.category].append(item)
        return [(category, buckets[category]) for category in order]

    def sinks_by_category(self) -> dict[str, list[SinkEntry]]:
        buckets: dict[str, list[SinkEntry]] = {}
        for sink in self.sinks:
            buckets.setdefault(sink.category, []).append(sink)
        return buckets

    def protocol(self, protocol_id: str) -> ProtocolPreset | None:
        return next((item for item in self.protocols if item.id == protocol_id), None)

    # -- context/browser-aware template filtering ----------------------------
    @staticmethod
    def skeleton_conflicts(skeleton: str, active_filters: Iterable[str]) -> bool:
        active = set(active_filters)
        if "filter_script_keyword" in active and re.search(r"<\s*/?\s*script\b", skeleton, re.I):
            return True
        if "filter_on_keyword" in active and (
            "{EVENT}" in skeleton or re.search(r"(?i)\bon[a-z]+\s*=", skeleton)
        ):
            return True
        if "filter_javascript_scheme" in active and "javascript:" in skeleton.lower():
            return True
        if "filter_data_scheme" in active and "data:" in skeleton.lower():
            return True
        if "filter_quotes" in active and re.search(r"['\"]", skeleton):
            return True
        if "filter_parens" in active and re.search(r"[()]", skeleton):
            return True
        return False

    def template_allowed(
        self,
        template: PayloadTemplate,
        context_id: str,
        browser_id: str,
        active_filters: Iterable[str] = (),
        *,
        apply_filter_conflicts: bool = False,
    ) -> bool:
        if template.legacy_only and browser_id != "ie":
            return False
        if template.browser_scope and browser_id not in template.browser_scope:
            return False
        if template.context_scope and context_id not in template.context_scope:
            return False
        if apply_filter_conflicts and self.skeleton_conflicts(template.skeleton, active_filters):
            return False
        return True

    def templates_for(
        self,
        context_id: str,
        browser_id: str,
        active_filters: Iterable[str] = (),
        *,
        apply_filter_conflicts: bool = True,
    ) -> list[PayloadTemplate]:
        return [
            template
            for template in self.templates
            if self.template_allowed(
                template,
                context_id,
                browser_id,
                active_filters,
                apply_filter_conflicts=apply_filter_conflicts,
            )
        ]

    def events_for_browser(self, browser_id: str) -> list[EventPreset]:
        if browser_id == "ie":
            return list(self.events)
        return [
            event
            for event in self.events
            if "WebKit 兼容前缀" not in event.browser_support
        ]

    def protocols_for(self, context_id: str, browser_id: str) -> list[ProtocolPreset]:
        labels = {
            "url_attribute",
            "html_attr_double",
            "html_attr_single",
            "html_attr_unquoted",
            "dom_sink",
            "markdown",
            "html_text",
            "svg",
        }
        return [
            protocol
            for protocol in self.protocols
            if protocol.applies_to_browser(browser_id)
            and (protocol.skeleton.startswith("<") or context_id in labels)
        ]

    # -- preset loading ------------------------------------------------------
    def load_directory(self, directory: Path) -> None:
        if not directory.exists() or not directory.is_dir():
            return
        for filename, key in PRESET_FILES:
            path = directory / filename
            if path.exists() and path.is_file():
                self.load_file(path, key)

    def load_file(self, path: Path, key: str | None = None) -> None:
        if key is None:
            key = path.stem
        try:
            data = load_preset_file(path)
            rows = extract_rows(data, key)
        except (PresetFormatError, OSError, ValueError) as exc:
            self.issues.append(PresetIssue(str(path), str(exc), "error"))
            return
        self.loaded_files.append(path)
        handlers = {
            "contexts": self._load_contexts,
            "browsers": self._load_browsers,
            "transforms": self._load_transforms,
            "events": self._load_events,
            "protocols": self._load_protocols,
            "templates": self._load_templates,
            "strategies": self._load_strategies,
            "sinks": self._load_sinks,
            "mxss": self._load_mxss,
            "filters": self._load_filters,
            "csp": self._load_csp,
        }
        handler = handlers.get(key)
        if handler is None:
            self.issues.append(PresetIssue(str(path), f"未知预设类别 {key!r}", "error"))
            return
        for index, row in enumerate(rows):
            try:
                if key == "csp":
                    self._load_csp_row(row)
                else:
                    handler(row, path, index)
            except Exception as exc:  # malformed one entry must not break startup
                self.issues.append(
                    PresetIssue(
                        f"{path} [{key}[{index}]]",
                        str(exc),
                        "error",
                    )
                )

    # -- individual loaders --------------------------------------------------
    def _load_contexts(self, row: dict[str, Any], path: Path, index: int) -> None:
        context_id = str(row.get("id", "")).strip()
        if not context_id:
            raise ValueError("context 缺少 id")
        if context_id in self.contexts:
            existing = self.contexts[context_id]
            if any(field in row for field in _CONTEXT_BEHAVIOR_FIELDS):
                merged = self._context_to_dict(existing)
                merged.update(row)
                merged["id"] = context_id
                self.contexts[context_id] = DeclarativeContext(merged)
                return
            updated = copy.copy(existing)
            for field in _CONTEXT_TEXT_FIELDS:
                if field in row:
                    setattr(updated, field, str(row[field]))
            for field in ("recommended_techniques", "related_filters"):
                if field in row:
                    setattr(updated, field, self._tuple(row[field]))
            self.contexts[context_id] = updated
            return
        if not str(row.get("name", "")).strip():
            raise ValueError("新 context 需要 name")
        self.contexts[context_id] = DeclarativeContext(row)

    @staticmethod
    def _context_to_dict(context: ContextProfile) -> dict[str, Any]:
        return {
            "id": context.id,
            "name": context.name,
            "short_name": context.short_name,
            "category": context.category,
            "description": context.description,
            "probe_skeleton": context.probe_skeleton,
            "close_method": context.close_method,
            "recommended_encoding": context.recommended_encoding,
            "pitfalls": context.pitfalls,
            "escape_label": context.escape_label,
            "probe_alt": context.probe_alt,
            "recommended_techniques": list(context.recommended_techniques),
            "related_filters": list(context.related_filters),
            "wrapper_prefix": getattr(context, "wrapper_prefix", ""),
            "wrapper_suffix": getattr(context, "wrapper_suffix", ""),
        }

    def _load_browsers(self, row: dict[str, Any], path: Path, index: int) -> None:
        browser_id = str(row.get("id", "")).strip()
        if not browser_id:
            raise ValueError("browser 缺少 id")
        if browser_id in self.browsers:
            updated = copy.copy(self.browsers[browser_id])
        else:
            if not str(row.get("name", "")).strip():
                raise ValueError("新 browser 需要 name")
            updated = BrowserProfile()
            updated.id = browser_id
        for field in _BROWSER_TEXT_FIELDS:
            if field in row:
                setattr(updated, field, str(row[field]))
        for field in _BROWSER_LIST_FIELDS:
            if field in row:
                setattr(updated, field, self._tuple(row[field]))
        if "legacy" in row:
            updated.legacy = bool(row["legacy"])
        self.browsers[browser_id] = updated

    def _load_transforms(self, row: dict[str, Any], path: Path, index: int) -> None:
        transform = YamlTransform(row)
        self._register_transform(transform, override=True)

    def _load_events(self, row: dict[str, Any], path: Path, index: int) -> None:
        name = str(row.get("name", "")).strip()
        if not name:
            raise ValueError("event 缺少 name")
        category = str(row.get("category", "custom")).strip() or "custom"
        event = EventPreset(
            name=name,
            category=category,
            category_label=str(
                row.get("category_label")
                or EVENT_CATEGORY_LABELS.get(category, category)
            ),
            trigger=str(row.get("trigger", "")),
            browser_support=str(row.get("browser_support", "按浏览器/版本验证")),
            notes=str(row.get("notes", "")),
            usable_in_tags=self._tuple(row.get("usable_in_tags", ("*",))),
        )
        self.events = self._replace_named(self.events, event, lambda item: item.name == name)

    def _load_protocols(self, row: dict[str, Any], path: Path, index: int) -> None:
        protocol_id = str(row.get("id", "")).strip()
        skeleton = str(row.get("skeleton", "")).strip()
        if not protocol_id or not skeleton:
            raise ValueError("protocol 需要 id 与 skeleton")
        protocol = ProtocolPreset(
            id=protocol_id,
            name=str(row.get("name", protocol_id)),
            skeleton=skeleton,
            description=str(row.get("description", "")),
            note=str(row.get("note", "")),
            legacy_only=bool(row.get("legacy_only", False)),
            browser_scope=self._tuple(row.get("browser_scope")),
        )
        self.protocols = self._replace_named(
            self.protocols, protocol, lambda item: item.id == protocol_id
        )

    def _load_templates(self, row: dict[str, Any], path: Path, index: int) -> None:
        template_id = str(row.get("id", "")).strip()
        skeleton = str(row.get("skeleton", "")).strip()
        if not template_id or not skeleton:
            raise ValueError("template 需要 id 与 skeleton")
        category = str(row.get("category", "custom")).strip() or "custom"
        template = PayloadTemplate(
            id=template_id,
            name=str(row.get("name", template_id)),
            category=category,
            category_label=str(
                row.get("category_label")
                or TEMPLATE_CATEGORY_LABELS.get(category, category)
            ),
            skeleton=skeleton,
            note=str(row.get("note", "自定义模板；占位符由使用者自行替换。")),
            kind=str(row.get("kind", "custom")),
            context_scope=self._tuple(row.get("context_scope")),
            browser_scope=self._tuple(row.get("browser_scope")),
            legacy_only=bool(row.get("legacy_only", False)),
        )
        self.templates = self._replace_named(
            self.templates, template, lambda item: item.id == template_id
        )

    def _load_strategies(self, row: dict[str, Any], path: Path, index: int) -> None:
        strategy_id = str(row.get("id", "")).strip()
        if not strategy_id:
            raise ValueError("strategy 缺少 id")
        strategy = StrategyPreset(
            id=strategy_id,
            name=str(row.get("name", strategy_id)),
            description=str(row.get("description", "")),
            chain_label=str(row.get("chain_label", "")),
            technique_ids=self._tuple(row.get("technique_ids")),
            applicable_when=self._tuple(row.get("applicable_when")),
            note=str(row.get("note", "")),
            concept_only=bool(row.get("concept_only", False)),
        )
        self.strategies = self._replace_named(
            self.strategies, strategy, lambda item: item.id == strategy_id
        )

    def _load_sinks(self, row: dict[str, Any], path: Path, index: int) -> None:
        name = str(row.get("name", "")).strip()
        category = str(row.get("category", "html")).strip() or "html"
        if not name:
            raise ValueError("sink 缺少 name")
        sink = SinkEntry(
            name=name,
            category=category,
            risk=str(row.get("risk", "")),
            note=str(row.get("note", "")),
        )
        self.sinks = self._replace_named(
            self.sinks,
            sink,
            lambda item: item.name == name and item.category == category,
        )

    def _load_mxss(self, row: dict[str, Any], path: Path, index: int) -> None:
        mxss_id = str(row.get("id", "")).strip()
        skeleton = str(row.get("skeleton", "")).strip()
        if not mxss_id or not skeleton:
            raise ValueError("mxss 需要 id 与 skeleton")
        item = MxssSkeleton(
            id=mxss_id,
            name=str(row.get("name", mxss_id)),
            skeleton=skeleton,
            browser_support=str(row.get("browser_support", "按解析器与版本验证")),
            parser_notes=str(row.get("parser_notes", "")),
            prerequisites=self._tuple(row.get("prerequisites")),
            contexts=self._tuple(row.get("contexts")),
            disabled=bool(row.get("disabled", False)),
        )
        self.mxss = self._replace_named(self.mxss, item, lambda entry: entry.id == mxss_id)

    def _load_filters(self, row: dict[str, Any], path: Path, index: int) -> None:
        filter_id = str(row.get("id", "")).strip()
        if not filter_id:
            raise ValueError("filter 缺少 id")
        item = FilterAssumption(
            id=filter_id,
            name=str(row.get("name", filter_id)),
            category=str(row.get("category", "自定义")),
            description=str(row.get("description", "")),
            hint=str(row.get("hint", "")),
            recommended=self._tuple(row.get("recommended")),
            conflict_pattern=str(row.get("conflict_pattern", "")),
            conflict_note=str(row.get("conflict_note", "")),
            conflict_flags=str(row.get("conflict_flags", "i")),
        )
        self.filters = self._replace_named(self.filters, item, lambda entry: entry.id == filter_id)

    def _load_csp(self, row: dict[str, Any], path: Path, index: int) -> None:
        # csp.yaml rows are grouped via ``kind``: csp/waf/header/charset.
        self._load_csp_row(row)

    def _load_csp_row(self, row: dict[str, Any]) -> None:
        kind = str(row.get("kind", "csp")).strip().lower()
        name = str(row.get("name", "")).strip()
        if not name:
            raise ValueError("csp.yaml 条目需要 name")
        summary = str(row.get("summary", row.get("description", "")))
        note = str(row.get("note", ""))
        if kind in {"csp", "directive", "keyword"}:
            item = CspHint(name, str(row.get("directive_kind", "指令")), summary, note)
            self.csp = self._replace_named(self.csp, item, lambda entry: entry.name == name)
        elif kind in {"waf", "waf_category"}:
            item = WafCategory(name, summary, str(row.get("hint", note)))
            self.waf_categories = self._replace_named(
                self.waf_categories, item, lambda entry: entry.name == name
            )
        elif kind in {"header", "response_header"}:
            item = HeaderHint(name, summary, note)
            self.headers = self._replace_named(self.headers, item, lambda entry: entry.name == name)
        elif kind in {"charset", "encoding"}:
            item = CharsetHint(name, summary, note)
            self.charsets = self._replace_named(self.charsets, item, lambda entry: entry.name == name)
        else:
            raise ValueError(f"未知 csp.yaml kind: {kind!r}")

    @staticmethod
    def _tuple(value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            return (value,)
        if isinstance(value, (list, tuple)):
            return tuple(str(item) for item in value)
        return (str(value),)

    @staticmethod
    def _replace_named(items: list, new_item, predicate):
        result = list(items)
        for index, item in enumerate(result):
            if predicate(item):
                result[index] = new_item
                return result
        result.append(new_item)
        return result

    # -- validation ----------------------------------------------------------
    def validate_references(self) -> list[PresetIssue]:
        if self._validated:
            return []
        self._validated = True
        new_issues: list[PresetIssue] = []
        transform_ids = set(self.transforms)
        filter_ids = {item.id for item in self.filters}
        context_ids = set(self.contexts)
        browser_ids = set(self.browsers)

        for transform in self.transform_list:
            for filter_id in transform.applicable_when:
                if filter_id not in filter_ids:
                    new_issues.append(
                        PresetIssue(
                            f"transform:{transform.id}",
                            f"applicable_when 引用了未知过滤器 {filter_id!r}",
                        )
                    )
            for context_id in transform.context_scope:
                if context_id not in context_ids:
                    new_issues.append(
                        PresetIssue(
                            f"transform:{transform.id}",
                            f"context_scope 引用了未知上下文 {context_id!r}",
                        )
                    )
            for browser_id in transform.browser_scope:
                if browser_id not in browser_ids:
                    new_issues.append(
                        PresetIssue(
                            f"transform:{transform.id}",
                            f"browser_scope 引用了未知浏览器 {browser_id!r}",
                        )
                    )

        for context in self.contexts.values():
            for transform_id in context.recommended_techniques:
                if transform_id not in transform_ids:
                    new_issues.append(
                        PresetIssue(
                            f"context:{context.id}",
                            f"recommended_techniques 引用了未知技术 {transform_id!r}",
                        )
                    )

        for strategy in self.strategies:
            for transform_id in strategy.technique_ids:
                if transform_id not in transform_ids:
                    new_issues.append(
                        PresetIssue(
                            f"strategy:{strategy.id}",
                            f"technique_ids 引用了未知技术 {transform_id!r}",
                        )
                    )

        for filter_item in self.filters:
            for transform_id in filter_item.recommended:
                if transform_id not in transform_ids:
                    new_issues.append(
                        PresetIssue(
                            f"filter:{filter_item.id}",
                            f"recommended 引用了未知技术 {transform_id!r}",
                        )
                    )

        self.issues.extend(new_issues)
        return new_issues


def load_registry(
    *,
    project_dir: Path | str | None = None,
    user_dir: Path | str | None = None,
    builtin_preset_dir: Path | str | None = None,
    include_builtin_dir: bool = True,
) -> Registry:
    """Load built-ins, project presets/ and ~/.xss-tui in that order."""

    registry = Registry()
    if include_builtin_dir:
        builtin_dir = (
            Path(builtin_preset_dir)
            if builtin_preset_dir is not None
            else Path(__file__).resolve().parent / "presets"
        )
        registry.load_directory(builtin_dir)
    project_root = Path(project_dir) if project_dir is not None else Path.cwd()
    registry.load_directory(project_root / "presets")
    user_root = Path(user_dir) if user_dir is not None else Path.home() / ".xss-tui"
    registry.load_directory(user_root)
    registry.validate_references()
    return registry


__all__ = ["Registry", "PresetIssue", "load_registry", "PRESET_FILES"]
