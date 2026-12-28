"""Single registry that the UI reads transforms, presets and knowledge from."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config_loader import (
    extract_entries,
    make_assumption,
    make_completion,
    make_custom_transform,
    make_strategy,
    make_template,
    read_yaml_file,
)
from .constants import (
    TARGET_CONTEXTS,
    TEMPLATE_CATEGORY_LABELS,
    TEMPLATE_CATEGORY_ORDER,
    TRANSFORM_CATEGORY_LABELS,
    TRANSFORM_CATEGORY_ORDER,
)
from .model import (
    CompletionItem,
    FilterAssumption,
    Strategy,
    UploadTemplate,
    UploadTransform,
)
from ..parsers import PROFILES as PARSER_PROFILES
from ..parsers import notes_for
from ..parsers import parser_options as parser_select_options
from ..htaccess import HtaccessGenerator
from ..transforms import BUILTIN_TRANSFORMS
from ..webshell.registry import WebshellRegistry
from ..webshell.spec import CodeSnippet

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
BUILTIN_PRESET_DIR = PACKAGE_ROOT / "presets"
BUILTIN_TEMPLATE_FILE = PACKAGE_ROOT / "templates" / "upload_templates.yaml"


@dataclass(frozen=True)
class SearchResult:
    kind: str
    id: str
    label: str
    detail: str


def _fuzzy_match(query: str, haystack: str) -> bool:
    query = query.strip().casefold()
    if not query:
        return True
    haystack = haystack.casefold()
    if query in haystack:
        return True
    position = 0
    for char in query:
        found = haystack.find(char, position)
        if found == -1:
            return False
        position = found + 1
    return True


def _scope_match(scope: list[str], value: str, *, parser_equivalence: bool = False) -> bool:
    if not scope or "any" in scope or "all" in scope or value in scope:
        return True
    if parser_equivalence and value == "php_fpm" and "php" in scope:
        return True
    if parser_equivalence and value == "php" and "php_fpm" in scope:
        return True
    return False


@dataclass
class Registry:
    """Loads built-ins, project presets and per-user overlays in order."""

    project_dir: Path | str | None = None
    user_dir: Path | str | None = None
    load_layers: bool = True

    def __post_init__(self) -> None:
        self.project_path = Path(self.project_dir) if self.project_dir is not None else Path.cwd()
        self.user_path = Path(self.user_dir) if self.user_dir is not None else Path.home() / ".upload-tui"
        self.transforms: dict[str, UploadTransform] = {}
        self.assumptions: dict[str, FilterAssumption] = {}
        self.strategies: dict[str, Strategy] = {}
        self.templates: dict[str, UploadTemplate] = {}
        self.completions: list[CompletionItem] = []
        self.category_order: list[str] = list(TRANSFORM_CATEGORY_ORDER)
        self.category_labels: dict[str, str] = dict(TRANSFORM_CATEGORY_LABELS)
        self.template_category_order: list[str] = list(TEMPLATE_CATEGORY_ORDER)
        self.template_category_labels: dict[str, str] = dict(TEMPLATE_CATEGORY_LABELS)
        self.warnings: list[str] = []
        self.loaded_files: list[str] = []
        self.custom_transform_ids: list[str] = []
        self.parser_profiles = {profile.id: profile for profile in PARSER_PROFILES}
        self.parser_notes = list(notes_for([], "php"))
        self.webshell = WebshellRegistry()
        self.htaccess = HtaccessGenerator()

        for transform in BUILTIN_TRANSFORMS:
            self._register_builtin_transform(transform)

        builtin_documents: list[tuple[str, Any]] = [
            ("内置 assumptions.yaml", read_yaml_file(BUILTIN_PRESET_DIR / "assumptions.yaml")),
            ("内置 strategies.yaml", read_yaml_file(BUILTIN_PRESET_DIR / "strategies.yaml")),
            ("内置 upload_templates.yaml", read_yaml_file(BUILTIN_TEMPLATE_FILE)),
            ("内置 webshell.yaml", read_yaml_file(BUILTIN_PRESET_DIR / "webshell.yaml")),
        ]
        for label, (document, warnings) in builtin_documents:
            self._absorb(label, {}, warnings)
            if document is not None:
                self._apply_document(document, label, builtin=True)

        if self.load_layers:
            project_presets = self.project_path / "presets"
            if project_presets.exists():
                self._load_layer(project_presets, "项目 presets/")
            self._load_layer(self.user_path, "用户 ~/.upload-tui/")

        self._validate_references()

    # ----------------------------------------------------------- load helpers
    def _absorb(self, source: str, payload: dict[str, Any] | None, warnings: list[str], path: Path | None = None) -> None:
        del payload
        if path is not None:
            self.loaded_files.append(f"{source}: {path}")
        for warning in warnings:
            self.warnings.append(f"[{source}] {warning}")

    def _load_layer(self, directory: Path, label: str) -> None:
        if not directory.is_dir():
            return
        # transforms first so same-layer assumptions can reference new ids.
        order = ["transforms.yaml", "assumptions.yaml", "strategies.yaml", "templates.yaml", "webshell.yaml"]
        for filename in order:
            path = directory / filename
            if not path.exists():
                continue
            document, warnings = read_yaml_file(path)
            for warning in warnings:
                self.warnings.append(f"[{label}] {warning}")
            if document is None:
                continue
            self.loaded_files.append(f"{label}: {path}")
            if isinstance(document, list):
                kind = {
                    "transforms.yaml": "transforms",
                    "assumptions.yaml": "assumptions",
                    "strategies.yaml": "strategies",
                    "templates.yaml": "templates",
                }.get(filename, "")
                if kind:
                    entries = [item for item in document if isinstance(item, dict)]
                    self._apply_entries(kind, entries, label, builtin=False)
                else:
                    self._apply_document(document, label, builtin=False)
            else:
                self._apply_document(document, label, builtin=False)

    def _apply_document(self, document: Any, label: str, *, builtin: bool) -> None:
        if not isinstance(document, dict):
            # Bare lists are accepted for transforms/assumptions/strategies.
            entries = [item for item in (document or []) if isinstance(item, dict)] if isinstance(document, list) else []
            if entries:
                self._apply_entries("auto", entries, label, builtin=builtin)
            return
        for key in ("transforms", "assumptions", "strategies", "templates", "completions"):
            for entry in extract_entries(document, key):
                try:
                    self._apply_one(key, entry, builtin=builtin)
                except (KeyError, ValueError, TypeError) as error:
                    self.warnings.append(f"[{label}] {key} 条目已跳过：{error}")
        if "webshell" in document and isinstance(document["webshell"], dict):
            self._apply_document(document["webshell"], label, builtin=builtin)
        else:
            self._apply_webshell_fields(document, label)

    def _apply_entries(self, kind: str, entries: list[dict[str, Any]], label: str, *, builtin: bool) -> None:
        for entry in entries:
            for candidate in ("transforms", "assumptions", "strategies", "templates", "completions"):
                if candidate == kind:
                    try:
                        self._apply_one(candidate, entry, builtin=builtin)
                    except (ValueError, TypeError) as error:
                        self.warnings.append(f"[{label}] 条目已跳过：{error}")

    def _apply_one(self, kind: str, entry: dict[str, Any], *, builtin: bool) -> None:
        if kind == "transforms":
            transform = make_custom_transform(entry)
            self._register_custom_transform(transform, builtin=builtin)
        elif kind == "assumptions":
            assumption = make_assumption(entry)
            self.assumptions[assumption.id] = assumption
        elif kind == "strategies":
            strategy = make_strategy(entry)
            self.strategies[strategy.id] = strategy
        elif kind == "templates":
            template = make_template(entry)
            self.templates[template.id] = template
            self._note_template_category(template.category)
        elif kind == "completions":
            completion = make_completion(entry)
            replaced = False
            for index, existing in enumerate(self.completions):
                if existing.id == completion.id:
                    self.completions[index] = completion
                    replaced = True
                    break
            if not replaced:
                self.completions.append(completion)

    def _apply_webshell_fields(self, document: dict[str, Any], label: str) -> None:
        functions = document.get("functions")
        if isinstance(functions, dict):
            for language, names in functions.items():
                if not isinstance(names, list):
                    self.warnings.append(f"[{label}] webshell.yaml functions.{language} 必须是列表")
                    continue
                self.webshell.add_extra_functions(str(language), [str(name) for name in names])
        snippets = document.get("snippets")
        if isinstance(snippets, list):
            for raw in snippets:
                if not isinstance(raw, dict):
                    self.warnings.append(f"[{label}] webshell.yaml snippets 条目必须是映射")
                    continue
                try:
                    language = str(raw.get("language") or "php")
                    snippet = CodeSnippet(
                        language=language,
                        skeleton=str(raw.get("skeleton") or ""),
                        description=str(raw.get("description") or ""),
                        prerequisites=[str(item) for item in (raw.get("prerequisites") or [])],
                        risk_note=str(raw.get("risk_note") or "自定义参考骨架；需在授权环境验证。"),
                        id=str(raw.get("id") or ""),
                        name=str(raw.get("name") or raw.get("id") or "custom"),
                    )
                    if not snippet.skeleton:
                        raise ValueError("skeleton 不能为空")
                    self.webshell.add_snippet(snippet)
                except (TypeError, ValueError) as error:
                    self.warnings.append(f"[{label}] webshell.yaml snippet 已跳过：{error}")

    # --------------------------------------------------------------- register
    def _register_builtin_transform(self, transform: UploadTransform) -> None:
        if transform.id in self.transforms:
            self.warnings.append(f"内置技术 id 重复，已跳过 {transform.id}")
            return
        self.transforms[transform.id] = transform
        self._note_transform_category(transform.category)

    def _register_custom_transform(self, transform: UploadTransform, *, builtin: bool) -> None:
        existing = self.transforms.get(transform.id)
        if existing is not None:
            if builtin or existing.source == "builtin":
                self.warnings.append(f"自定义/预设技术 id「{transform.id}」与内置技术重名，已跳过")
                return
            # A later custom layer may refine an earlier custom transform.
            self.transforms[transform.id] = transform
        else:
            self.transforms[transform.id] = transform
        self._note_transform_category(transform.category)
        if transform.id not in self.custom_transform_ids:
            self.custom_transform_ids.append(transform.id)

    def _note_transform_category(self, category: str) -> None:
        if category not in self.category_order:
            self.category_order.append(category)
        if category not in self.category_labels:
            self.category_labels[category] = category

    def _note_template_category(self, category: str) -> None:
        if category not in self.template_category_order:
            self.template_category_order.append(category)
        if category not in self.template_category_labels:
            self.template_category_labels[category] = category

    def _validate_references(self) -> None:
        for assumption in self.assumptions.values():
            for transform_id in assumption.recommended_transforms:
                if transform_id not in self.transforms:
                    self.warnings.append(
                        f"假设「{assumption.name}」推荐了不存在的技术 id「{transform_id}」"
                    )
        for transform in self.transforms.values():
            for assumption_id in transform.applicable_when:
                if assumption_id not in self.assumptions:
                    self.warnings.append(
                        f"技术「{transform.name}」引用了未知假设「{assumption_id}」"
                    )
        for strategy in self.strategies.values():
            for transform_id in strategy.chain:
                if transform_id not in self.transforms:
                    self.warnings.append(
                        f"策略「{strategy.name}」引用了不存在的技术 id「{transform_id}」"
                    )
        known_completion_ids: dict[str, CompletionItem] = {}
        for completion in self.completions:
            if completion.template_id and completion.template_id not in self.templates:
                self.warnings.append(
                    f"补全「{completion.id}」引用了不存在的模板 id「{completion.template_id}」"
                )
                continue
            if completion.template_id:
                completion.insert = self.templates[completion.template_id].template
            if not completion.insert:
                self.warnings.append(f"补全「{completion.id}」没有可插入内容")
                continue
            known_completion_ids[completion.id] = completion
        # Preserve order while dropping broken completion entries.
        self.completions = [item for item in self.completions if item.id in known_completion_ids]

    # ----------------------------------------------------------------- lookup
    def get_transform(self, transform_id: str) -> UploadTransform | None:
        return self.transforms.get(transform_id)

    def get_assumption(self, assumption_id: str) -> FilterAssumption | None:
        return self.assumptions.get(assumption_id)

    def get_strategy(self, strategy_id: str) -> Strategy | None:
        return self.strategies.get(strategy_id)

    def get_template(self, template_id: str) -> UploadTemplate | None:
        return self.templates.get(template_id)

    def category_label(self, category: str) -> str:
        return self.category_labels.get(category, category)

    def template_category_label(self, category: str) -> str:
        return self.template_category_labels.get(category, category)

    def grouped_transforms(self) -> list[tuple[str, str, list[UploadTransform]]]:
        groups: list[tuple[str, str, list[UploadTransform]]] = []
        for category in self.category_order:
            items = [transform for transform in self.transforms.values() if transform.category == category]
            if items:
                groups.append((category, self.category_label(category), items))
        return groups

    def transform_categories(self) -> list[tuple[str, str]]:
        return [(category, self.category_label(category)) for category, _label, _items in self.grouped_transforms()]

    def template_categories(self) -> list[tuple[str, str]]:
        """Select options as (label, value), including the all-templates entry."""
        result: list[tuple[str, str]] = [("全部", "all")]
        for category in self.template_category_order:
            if any(template.category == category for template in self.templates.values()):
                result.append((self.template_category_label(category), category))
        return result

    def strategies_in_order(self) -> list[Strategy]:
        return list(self.strategies.values())

    def assumptions_in_order(self) -> list[FilterAssumption]:
        return list(self.assumptions.values())

    def parser_options(self) -> list[tuple[str, str]]:
        return parser_select_options()

    def contexts(self) -> list[tuple[str, str]]:
        return list(TARGET_CONTEXTS)

    # ------------------------------------------------------------ templates
    @staticmethod
    def _template_compatible(
        template: UploadTemplate,
        parser: str,
        context: str,
        language: str,
    ) -> bool:
        return (
            _scope_match(template.parser_scope, parser, parser_equivalence=True)
            and _scope_match(template.context_scope, context)
            and _scope_match(template.language_scope, language)
        )

    def visible_templates(
        self,
        parser: str,
        context: str,
        language: str,
        assumptions: list[str],
        category: str = "all",
        query: str = "",
    ) -> list[UploadTemplate]:
        selected = set(assumptions)
        needle = query.strip().casefold()
        results: list[tuple[int, int, UploadTemplate]] = []
        for order, template in enumerate(self.templates.values()):
            if category not in ("all", "", None) and template.category != category:
                continue
            if not self._template_compatible(template, parser, context, language):
                continue
            haystack = " ".join(
                [
                    template.id,
                    template.name,
                    template.category,
                    self.template_category_label(template.category),
                    template.description,
                    template.template,
                    " ".join(template.triggers),
                ]
            )
            if needle and not _fuzzy_match(needle, haystack):
                continue
            relevance = 1 if selected & set(template.assumption_scope) else 0
            results.append((-relevance, order, template))
        results.sort(key=lambda row: (row[0], row[1]))
        return [template for _relevance, _order, template in results]

    # ----------------------------------------------------------- completions
    def completion_candidates(
        self,
        query: str,
        parser: str,
        context: str,
        language: str,
        assumptions: list[str],
        limit: int = 10,
    ) -> list[CompletionItem]:
        query = query.strip()
        if not query:
            return []
        lowered = query.casefold()
        selected = set(assumptions)
        matches: list[tuple[int, int, CompletionItem]] = []
        for order, item in enumerate(self.completions):
            if not item.prefix.casefold().startswith(lowered):
                continue
            if not _scope_match(item.parser_scope, parser, parser_equivalence=True):
                continue
            if not _scope_match(item.context_scope, context):
                continue
            if not _scope_match(item.language_scope, language):
                continue
            insert = item.insert
            if item.template_id:
                template = self.templates.get(item.template_id)
                if template is None:
                    continue
                insert = template.template
            if not insert:
                continue
            relevance = 1 if selected & set(item.assumption_scope) else 0
            matches.append((-relevance, order, CompletionItem(
                id=item.id,
                prefix=item.prefix,
                label=item.label,
                insert=insert,
                kind=item.kind,
                parser_scope=list(item.parser_scope),
                context_scope=list(item.context_scope),
                language_scope=list(item.language_scope),
                assumption_scope=list(item.assumption_scope),
                template_id=item.template_id,
            )))
        matches.sort(key=lambda row: (row[0], len(row[2].prefix), row[1]))
        return [item for _r, _o, item in matches[:limit]]

    # --------------------------------------------------------------- search
    def search(self, query: str, limit: int = 80) -> list[SearchResult]:
        needle = query.strip()
        if not needle:
            return []
        results: list[SearchResult] = []
        for transform in self.transforms.values():
            haystack = " ".join(
                [
                    transform.id,
                    transform.name,
                    transform.description,
                    transform.example,
                    transform.risk_note,
                    transform.category,
                    self.category_label(transform.category),
                ]
            )
            if _fuzzy_match(needle, haystack):
                results.append(
                    SearchResult(
                        "transform",
                        transform.id,
                        transform.name,
                        f"{self.category_label(transform.category)} · {transform.example}",
                    )
                )
        for template in self.templates.values():
            haystack = " ".join(
                [
                    template.id,
                    template.name,
                    template.description,
                    template.template,
                    self.template_category_label(template.category),
                ]
            )
            if _fuzzy_match(needle, haystack):
                results.append(
                    SearchResult(
                        "template",
                        template.id,
                        template.name,
                        f"{self.template_category_label(template.category)} · {template.description}",
                    )
                )
        for assumption in self.assumptions.values():
            haystack = " ".join([assumption.id, assumption.name, assumption.description])
            if _fuzzy_match(needle, haystack):
                results.append(
                    SearchResult("assumption", assumption.id, assumption.name, assumption.description)
                )
        for strategy in self.strategies.values():
            haystack = " ".join([strategy.id, strategy.name, strategy.description, strategy.scenario])
            if _fuzzy_match(needle, haystack):
                results.append(
                    SearchResult("strategy", strategy.id, strategy.name, strategy.description)
                )
        for note in self.parser_notes:
            haystack = " ".join([note.id, note.title, note.summary, note.mechanism, note.limitation])
            if _fuzzy_match(needle, haystack):
                results.append(SearchResult("parser", note.id, note.title, note.summary))
        return results[:limit]

    # ------------------------------------------------------------- knowledge
    def notes_for(self, selected_assumptions: list[str], parser: str):
        return notes_for(selected_assumptions, parser)

    def profile_for(self, parser: str):
        return self.parser_profiles.get(parser, self.parser_profiles["generic"])
