"""Registry of transforms, assumptions, strategies and templates."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .catalog import (
    ASSUMPTIONS,
    CATEGORY_LABELS,
    CATEGORY_ORDER,
    PARAM_NAMES,
    STRATEGIES,
    TEMPLATE_CATEGORY_LABELS,
    TEMPLATE_CATEGORY_ORDER,
    TEMPLATES,
    Assumption,
    Strategy,
    Template,
)
from .custom_transforms import DEFAULT_CUSTOM_PATH, load_custom_transforms
from .transforms import BUILTIN_TRANSFORM_CLASSES
from .transforms.base import Transform


@dataclass
class Registry:
    """Loads built-ins plus the optional user YAML and builds lookup indexes."""

    custom_path: Path | None = None
    transforms: dict[str, Transform] = field(default_factory=dict, init=False)
    assumptions: dict[str, Assumption] = field(default_factory=dict, init=False)
    strategies: dict[str, Strategy] = field(default_factory=dict, init=False)
    templates: dict[str, Template] = field(default_factory=dict, init=False)
    by_category: dict[str, list[Transform]] = field(default_factory=dict, init=False)
    by_assumption: dict[str, list[Transform]] = field(default_factory=dict, init=False)
    by_protocol: dict[str, list[Transform]] = field(default_factory=dict, init=False)
    category_order: list[str] = field(default_factory=list, init=False)
    warnings: list[str] = field(default_factory=list, init=False)
    loaded_custom_ids: list[str] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self.assumptions = {item.id: item for item in ASSUMPTIONS}
        self.strategies = {item.id: item for item in STRATEGIES}
        self.templates = {item.id: item for item in TEMPLATES}
        self.by_assumption = {item.id: [] for item in ASSUMPTIONS}
        self.by_protocol = {}
        self.category_order = list(CATEGORY_ORDER)

        for transform_class in BUILTIN_TRANSFORM_CLASSES:
            self._register(transform_class())

        path = self.custom_path or DEFAULT_CUSTOM_PATH
        custom, load_warnings = load_custom_transforms(path)
        self.warnings.extend(load_warnings)
        for transform in custom:
            if transform.id in self.transforms:
                self.warnings.append(
                    f"自定义 transform 的 id「{transform.id}」与内置技术重名，已跳过"
                )
                continue
            self._register(transform)
            self.loaded_custom_ids.append(transform.id)
            for assumption_id in transform.applicable_when:
                if assumption_id not in self.assumptions:
                    self.warnings.append(
                        f"自定义 transform「{transform.id}」引用了未知假设「{assumption_id}」"
                    )
                    break

        self._validate_strategies()

    def _register(self, transform: Transform) -> None:
        if transform.id in self.transforms:
            raise ValueError(f"duplicate transform id: {transform.id}")
        self.transforms[transform.id] = transform
        self.by_category.setdefault(transform.category, []).append(transform)
        if transform.category not in self.category_order:
            self.category_order.append(transform.category)
        for assumption_id in transform.applicable_when:
            self.by_assumption.setdefault(assumption_id, []).append(transform)
        for scope in transform.protocol_scope:
            self.by_protocol.setdefault(scope, []).append(transform)

    def _validate_strategies(self) -> None:
        for strategy in self.strategies.values():
            for transform_id in strategy.chain:
                if transform_id not in self.transforms:
                    self.warnings.append(
                        f"策略「{strategy.name}」引用了不存在的技术 id「{transform_id}」"
                    )
        for assumption in self.assumptions.values():
            for transform_id in assumption.highlights:
                if transform_id not in self.transforms:
                    self.warnings.append(
                        f"假设「{assumption.name}」的推荐技术「{transform_id}」不存在"
                    )

    # ------------------------------------------------------------------ lookup
    def get(self, transform_id: str) -> Transform | None:
        return self.transforms.get(transform_id)

    def get_assumption(self, assumption_id: str) -> Assumption | None:
        return self.assumptions.get(assumption_id)

    def get_strategy(self, strategy_id: str) -> Strategy | None:
        return self.strategies.get(strategy_id)

    def get_template(self, template_id: str) -> Template | None:
        return self.templates.get(template_id)

    def category_label(self, category: str) -> str:
        return CATEGORY_LABELS.get(category, category)

    def grouped_transforms(self) -> list[tuple[str, str, list[Transform]]]:
        groups: list[tuple[str, str, list[Transform]]] = []
        for category in self.category_order:
            items = self.by_category.get(category, [])
            if items:
                groups.append((category, self.category_label(category), list(items)))
        return groups

    def grouped_templates(self) -> list[tuple[str, str, list[Template]]]:
        groups: list[tuple[str, str, list[Template]]] = []
        for category in TEMPLATE_CATEGORY_ORDER:
            items = [template for template in self.templates.values() if template.category == category]
            if items:
                groups.append((category, TEMPLATE_CATEGORY_LABELS.get(category, category), items))
        return groups

    def assumptions_for_transform(self, transform: Transform) -> list[Assumption]:
        return [self.assumptions[aid] for aid in transform.applicable_when if aid in self.assumptions]

    def matching_protocols(self, selected: str) -> list[Transform]:
        """Return transforms compatible with the protocol selector value."""

        if selected == "any":
            return list(self.transforms.values())
        if selected == "http_https":
            allowed = {"http", "https", "any"}
        else:
            allowed = {selected, "any"}
        return [
            transform
            for transform in self.transforms.values()
            if allowed.intersection(transform.protocol_scope)
        ]

    def search_transforms(self, query: str) -> list[Transform]:
        needle = query.strip().lower()
        items = list(self.transforms.values())
        if not needle:
            return items
        matches: list[Transform] = []
        for transform in items:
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
            ).lower()
            if needle in haystack:
                matches.append(transform)
        return matches

    @property
    def param_names(self) -> list[str]:
        return list(PARAM_NAMES)
