"""Registry of obfuscators, strategies, templates, and their indexes."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Iterable

from .constants import CATEGORIES, CATEGORY_NAMES, SHELLS, user_extension_path
from .filters import FILTER_IDS, FILTERS
from .obfuscators import Obfuscator, builtin_obfuscators
from .obfuscators.yaml_extension import load_yaml_obfuscators
from .strategies import STRATEGIES, StrategyPreset
from .templates import TEMPLATES, CommandTemplate


class RegistryError(ValueError):
    """Raised when a built-in registry invariant is broken."""


class Registry:
    """Single source of truth for all selectable techniques and presets."""

    def __init__(self) -> None:
        self.obfuscators: list[Obfuscator] = []
        self.by_id: dict[str, Obfuscator] = {}
        self.by_category: dict[str, list[Obfuscator]] = {}
        self.by_filter: dict[str, list[Obfuscator]] = {}
        self.by_shell: dict[str, list[Obfuscator]] = {shell: [] for shell in SHELLS}
        self.strategies: list[StrategyPreset] = list(STRATEGIES)
        self.strategy_by_id: dict[str, StrategyPreset] = {s.id: s for s in STRATEGIES}
        self.templates: list[CommandTemplate] = list(TEMPLATES)
        self.template_by_id: dict[str, CommandTemplate] = {t.id: t for t in TEMPLATES}
        self.templates_by_category: dict[str, list[CommandTemplate]] = {}
        self.load_warnings: list[str] = []

    # ------------------------------------------------------------------
    # Construction and indexing
    # ------------------------------------------------------------------
    @classmethod
    def load(
        cls,
        *,
        user_extensions: bool = True,
        user_path: Path | None = None,
    ) -> "Registry":
        registry = cls()
        registry._register_builtins()
        if user_extensions:
            registry._register_user_extensions(user_path or user_extension_path())
        registry._validate()
        registry._rebuild_indexes()
        return registry

    def _register_builtins(self) -> None:
        for instance in builtin_obfuscators():
            self._add(instance)

    def _register_user_extensions(self, path: Path) -> None:
        loaded, warnings = load_yaml_obfuscators(path)
        self.load_warnings.extend(warnings)
        for instance in loaded:
            if instance.id in self.by_id:
                self.load_warnings.append(
                    f"YAML 条目 {instance.id}: 与已注册技术 id 冲突，已忽略。"
                )
                continue
            try:
                self._validate_obfuscator(instance)
            except RegistryError as exc:
                self.load_warnings.append(f"YAML 条目 {instance.id}: {exc}")
                continue
            self._add(instance)

    def _add(self, instance: Obfuscator) -> None:
        if not instance.id:
            raise RegistryError(f"{type(instance).__name__} 缺少 id")
        if instance.id in self.by_id:
            raise RegistryError(f"重复的技术 id: {instance.id}")
        self._validate_obfuscator(instance)
        self.obfuscators.append(instance)
        self.by_id[instance.id] = instance

    def _validate_obfuscator(self, instance: Obfuscator) -> None:
        if instance.category not in CATEGORY_NAMES:
            raise RegistryError(f"{instance.id}: 未知类别 {instance.category!r}")
        if not instance.shell_compatibility or any(
            shell not in SHELLS for shell in instance.shell_compatibility
        ):
            raise RegistryError(f"{instance.id}: shell_compatibility 必须是 {SHELLS} 的非空子集")
        for filter_id in list(instance.applicable_when) + list(instance.avoid_when):
            if filter_id not in FILTER_IDS:
                raise RegistryError(f"{instance.id}: 未知过滤器 ID {filter_id!r}")
        for filter_id in instance.recommend_ranks:
            if filter_id not in FILTER_IDS:
                raise RegistryError(f"{instance.id}: recommend_ranks 含未知过滤器 ID {filter_id!r}")
        if not isinstance(instance.requires, list):
            raise RegistryError(f"{instance.id}: requires 必须是列表")
        if not isinstance(instance.example, str):
            raise RegistryError(f"{instance.id}: example 必须是字符串")

    def _validate(self) -> None:
        builtin_ids = set(self.by_id)
        for strategy in self.strategies:
            for step in strategy.steps:
                if step not in builtin_ids:
                    raise RegistryError(f"策略 {strategy.id} 引用未知技术 {step!r}")
        if len(self.strategy_by_id) != len(self.strategies):
            raise RegistryError("策略 id 重复")
        if len(self.template_by_id) != len(self.templates):
            raise RegistryError("模板 id 重复")
        # Every built-in filter should have at least one candidate, so that the
        # recommendation panel is never empty for a selectable assumption.
        for filter_id in FILTER_IDS:
            if not any(filter_id in ob.applicable_when for ob in self.obfuscators):
                raise RegistryError(f"过滤器 {filter_id} 没有任何推荐技术")

    def _rebuild_indexes(self) -> None:
        self.by_category = {name: [] for name in CATEGORY_NAMES}
        self.by_filter = {fid: [] for fid in FILTER_IDS}
        self.by_shell = {shell: [] for shell in SHELLS}
        for instance in self.obfuscators:
            self.by_category.setdefault(instance.category, []).append(instance)
            for filter_id in instance.applicable_when:
                self.by_filter[filter_id].append(instance)
            for shell in instance.shell_compatibility:
                self.by_shell[shell].append(instance)
        self.templates_by_category = {}
        for template in self.templates:
            self.templates_by_category.setdefault(template.category, []).append(template)

    # ------------------------------------------------------------------
    # Lookups
    # ------------------------------------------------------------------
    def get(self, technique_id: str) -> Obfuscator | None:
        return self.by_id.get(technique_id)

    def categories(self) -> list[tuple[str, str, str, list[Obfuscator]]]:
        return [
            (letter, name, hint, self.by_category.get(name, []))
            for letter, name, hint in CATEGORIES
            if self.by_category.get(name)
        ]

    def is_compatible(self, technique_id: str, shell: str) -> bool:
        instance = self.by_id.get(technique_id)
        return bool(instance and shell in instance.shell_compatibility)

    def get_example(self, instance: Obfuscator) -> str:
        if instance.example:
            return instance.example
        try:
            return instance.obfuscate("cat /etc/passwd")
        except Exception:
            return "（此技术需要特定输入结构，示例略）"

    def filter_name(self, filter_id: str) -> str:
        for item in FILTERS:
            if item.id == filter_id:
                return item.name
        return filter_id

    def quick_reference_text(self, query: str = "") -> str:
        """Render the full built-in technique reference as plain text."""
        lines: list[str] = []
        lines.append("bash-evasiv-tui 技术速查")
        lines.append("仅限授权测试。所有变换都只生成文本，不执行命令、不访问网络。")
        lines.append("")
        needle = query.strip().lower()
        for letter, category, hint, items in self.categories():
            if needle:
                filtered = [
                    item for item in items
                    if needle in " ".join(
                        [item.id, item.name, item.category, item.description,
                         item.principle, item.example, item.risk_note, " ".join(item.requires)]
                    ).lower()
                ]
            else:
                filtered = items
            if not filtered:
                continue
            lines.append(f"===== {letter}. {category} — {hint} =====")
            for item in filtered:
                lines.append(f"[{item.id}] {item.name}")
                lines.append(f"  原理：{item.principle or item.description}")
                lines.append(f"  示例：{self.get_example(item)}")
                lines.append(f"  适用假设：{', '.join(item.applicable_when) or '（无）'}")
                lines.append(f"  依赖命令：{', '.join(item.requires) or '无'}")
                lines.append(f"  Shell：{', '.join(item.shell_compatibility)}")
                lines.append(f"  限制：{item.risk_note or '无'}")
                lines.append("")
        if not lines or lines[-1] != "":
            lines.append("")
        if needle and not any(f"[{item.id}]" in "\n".join(lines) for item in self.obfuscators):
            lines.insert(2, f"没有匹配 “{query}” 的技术。\n")
        return "\n".join(lines)


__all__ = ["Registry", "RegistryError", "Iterable"]
