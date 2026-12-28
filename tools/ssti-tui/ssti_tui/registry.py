"""Central registry and preset loading.

Load order: Python built-ins, ``<project>/presets/``, ``~/.ssti-tui/``.
Later layers override earlier entries with the same id and append new ones.
"""

from __future__ import annotations

from dataclasses import replace
import dataclasses
import json
from pathlib import Path
import re
from typing import Any, Iterable

from .chains import BUILTIN_CHAINS, CHAIN_CATEGORY_LABELS, CHAIN_CATEGORY_ORDER, chain as make_chain
from .engines import ENGINES as BUILTIN_ENGINES, ENGINE_ORDER, ProfileEngine, TemplateEngine, make_yaml_engine, resolve_engine_name
from .models import (
    Assumption,
    ContextMode,
    ObjectChain,
    StrategyPreset,
    TemplatePreset,
)
from .presets import (
    ASSUMPTION_CATEGORY_ORDER,
    ASSUMPTIONS,
    CONTEXTS,
    CONTEXT_ORDER,
    STRATEGIES,
    TEMPLATE_CATEGORY_ORDER,
    TEMPLATES,
)
from .syntax import context_scope_matches, scope_matches
from .transforms import BUILTIN_TRANSFORMS, CATEGORY_ORDER as TRANSFORM_CATEGORY_ORDER, Transform, make_custom_transform
from .yaml_loader import YamlError, load_yaml_file


def _as_tuple(value: Any, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    if value is None:
        return default
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


def _placeholder_names(skeleton: str) -> tuple[str, ...]:
    found: list[str] = []
    for match in re.finditer(r"\{([A-Z][A-Z0-9_]*)\}", skeleton):
        name = match.group(1)
        if name not in found:
            found.append(name)
    return tuple(found)


def _first_error_message(error: Exception) -> str:
    return f"{type(error).__name__}: {error}"


class Registry:
    """Holds all loaded plugins and presets plus lookup helpers."""

    def __init__(self) -> None:
        self.engines: dict[str, TemplateEngine] = {engine.id: engine for engine in BUILTIN_ENGINES.values()}
        self.engine_order: list[str] = list(ENGINE_ORDER)
        self.transforms: dict[str, Transform] = {item.id: item for item in BUILTIN_TRANSFORMS}
        self.transform_order: list[str] = [item.id for item in BUILTIN_TRANSFORMS]
        self.templates: dict[str, TemplatePreset] = {item.id: item for item in TEMPLATES}
        self.template_order: list[str] = [item.id for item in TEMPLATES]
        self.strategies: dict[str, StrategyPreset] = {item.id: item for item in STRATEGIES}
        self.strategy_order: list[str] = [item.id for item in STRATEGIES]
        self.assumptions: dict[str, Assumption] = {item.id: item for item in ASSUMPTIONS}
        self.assumption_order: list[str] = [item.id for item in ASSUMPTIONS]
        self.chains: dict[str, ObjectChain] = {item.id: item for item in BUILTIN_CHAINS}
        self.chain_order: list[str] = [item.id for item in BUILTIN_CHAINS]
        self.contexts: dict[str, ContextMode] = {item.id: item for item in CONTEXTS}
        self.context_order: list[str] = list(CONTEXT_ORDER)
        self.load_warnings: list[str] = []

    # -- basic lookups ---------------------------------------------------
    def get_engine(self, engine_id: str) -> TemplateEngine:
        return self.engines[engine_id]

    def resolve_engine(self, value: str | None) -> str | None:
        if value is None:
            return None
        if value in self.engines:
            return value
        resolved = resolve_engine_name(value)
        if resolved in self.engines:
            return resolved
        normalized = re.sub(r"[^a-z0-9]+", "", value.strip().lower())
        for engine in self.engines.values():
            if normalized in {
                re.sub(r"[^a-z0-9]+", "", engine.id.lower()),
                re.sub(r"[^a-z0-9]+", "", engine.name.lower()),
            }:
                return engine.id
        return None

    def resolve_context(self, value: str | None) -> str | None:
        if value is None:
            return None
        if value in self.contexts:
            return value
        normalized = re.sub(r"[^a-z0-9]+", "", value.strip().lower())
        for context in self.contexts.values():
            if normalized in {
                re.sub(r"[^a-z0-9]+", "", context.id.lower()),
                re.sub(r"[^a-z0-9]+", "", context.name.lower()),
            }:
                return context.id
        return None

    def engine_names(self) -> dict[str, str]:
        return {engine.id: engine.name for engine in self.engines.values()}

    def ordered_engines(self) -> list[TemplateEngine]:
        return [self.engines[item] for item in self.engine_order if item in self.engines]

    def ordered_transforms(self) -> list[Transform]:
        return [self.transforms[item] for item in self.transform_order if item in self.transforms]

    def ordered_chains(self) -> list[ObjectChain]:
        return [self.chains[item] for item in self.chain_order if item in self.chains]

    def ordered_templates(self) -> list[TemplatePreset]:
        return [self.templates[item] for item in self.template_order if item in self.templates]

    def ordered_strategies(self) -> list[StrategyPreset]:
        return [self.strategies[item] for item in self.strategy_order if item in self.strategies]

    def get_transform(self, transform_id: str) -> Transform | None:
        return self.transforms.get(transform_id)

    def get_chain(self, chain_id: str) -> ObjectChain | None:
        return self.chains.get(chain_id)

    def get_template(self, template_id: str) -> TemplatePreset | None:
        return self.templates.get(template_id)

    def get_strategy(self, strategy_id: str) -> StrategyPreset | None:
        return self.strategies.get(strategy_id)

    # -- scope aware lookups --------------------------------------------
    def transform_sort_key(self, transform: Transform) -> tuple[int, int]:
        try:
            category_index = TRANSFORM_CATEGORY_ORDER.index(transform.category)
        except ValueError:
            category_index = len(TRANSFORM_CATEGORY_ORDER)
        try:
            order_index = self.transform_order.index(transform.id)
        except ValueError:
            order_index = 10**6
        return category_index, order_index

    def _engine_query(self, query: str) -> list[TemplateEngine]:
        normalized = query.strip().lower()
        if not normalized:
            return []
        result: list[TemplateEngine] = []
        compact = re.sub(r"[^a-z0-9]+", "", normalized)
        for engine in self.engines.values():
            if (
                normalized in engine.id.lower()
                or normalized in engine.name.lower()
                or compact in re.sub(r"[^a-z0-9]+", "", engine.id.lower())
                or compact in re.sub(r"[^a-z0-9]+", "", engine.name.lower())
            ):
                result.append(engine)
        return result

    def _transform_haystack(self, transform: Transform) -> str:
        engine_names = []
        for token in transform.engine_scope:
            if token == "*":
                continue
            engine = self.engines.get(token)
            if engine is None:
                for candidate in self.engines.values():
                    if candidate.family == token:
                        engine_names.append(candidate.name)
            else:
                engine_names.append(engine.name)
        parts = [
            transform.id,
            transform.name,
            transform.category,
            transform.description,
            transform.applicable_when,
            transform.risk_note,
            transform.example,
            " ".join(transform.tags),
            " ".join(transform.requires),
            " ".join(engine_names),
        ]
        return "\n".join(parts).lower()

    def transforms_for(self, engine: TemplateEngine, context_id: str, query: str = "") -> list[Transform]:
        q = query.strip().lower()
        matched_engines = self._engine_query(q) if q else []
        result: list[Transform] = []
        for transform in self.ordered_transforms():
            if q:
                if matched_engines and any(engine.matches_scope(transform.engine_scope) for engine in matched_engines):
                    pass
                elif q not in self._transform_haystack(transform):
                    continue
            result.append(transform)
        result.sort(key=self.transform_sort_key)
        return result

    def _template_haystack(self, template: TemplatePreset) -> str:
        engine_names = []
        for token in template.engine_scope:
            if token == "*":
                continue
            engine = self.engines.get(token)
            if engine is None:
                for candidate in self.engines.values():
                    if candidate.family == token:
                        engine_names.append(candidate.name)
            else:
                engine_names.append(engine.name)
        return "\n".join(
            [
                template.id,
                template.name,
                template.category,
                template.description,
                template.injection_use,
                template.template,
                template.risk_note,
                " ".join(template.requires),
                " ".join(engine_names),
            ]
        ).lower()

    def templates_for(self, engine: TemplateEngine, context_id: str, query: str = "") -> list[TemplatePreset]:
        q = query.strip().lower()
        matched_engines = self._engine_query(q) if q else []
        candidates: list[TemplatePreset] = []
        for template in self.ordered_templates():
            if not scope_matches(template.engine_scope, engine):
                continue
            # "raw" means the output context is still unknown, so show all
            # templates valid for the engine instead of prematurely hiding them.
            if context_id != "raw" and not context_scope_matches(template.context_scope, context_id):
                continue
            if q:
                if matched_engines:
                    if engine not in matched_engines:
                        # Query names another engine: keep only explicitly
                        # engine-tagged templates that also mention that engine.
                        other_names = " ".join(item.name for item in matched_engines).lower()
                        if other_names not in self._template_haystack(template):
                            continue
                elif q not in self._template_haystack(template):
                    continue
            candidates.append(template)
        candidates.sort(
            key=lambda item: (
                TEMPLATE_CATEGORY_ORDER.index(item.category)
                if item.category in TEMPLATE_CATEGORY_ORDER
                else len(TEMPLATE_CATEGORY_ORDER),
                self.template_order.index(item.id),
            )
        )
        return candidates

    def chain_engine(self, chain: ObjectChain) -> TemplateEngine | None:
        return self.engines.get(chain.engine)

    def chain_matches_engine(self, chain: ObjectChain, engine: TemplateEngine) -> bool:
        if chain.engine == engine.id:
            return True
        chain_engine = self.engines.get(chain.engine)
        return chain_engine is not None and chain_engine.family == engine.family

    def _chain_haystack(self, chain: ObjectChain) -> str:
        chain_engine = self.engines.get(chain.engine)
        engine_name = chain_engine.name if chain_engine else chain.engine
        category_label = CHAIN_CATEGORY_LABELS.get(chain.category, chain.category)
        return "\n".join(
            [
                chain.id,
                chain.name,
                chain.engine,
                engine_name,
                chain.category,
                category_label,
                chain.entry_object,
                chain.engine_version,
                chain.chain_skeleton,
                chain.example_skeleton,
                "\n".join(chain.steps),
                "\n".join(chain.prerequisites),
                chain.limitations,
                chain.risk_note,
            ]
        ).lower()

    def chains_for(
        self,
        engine: TemplateEngine | None = None,
        *,
        engine_filter: str = "current",
        query: str = "",
        category: str = "",
        context_id: str = "",
    ) -> list[ObjectChain]:
        """Filter chains by engine, category and keyword.

        ``engine_filter`` may be ``current`` (engine family included),
        ``all``, or an explicit engine id.
        """

        q = query.strip().lower()
        selected_engine: TemplateEngine | None = None
        if engine_filter == "current":
            selected_engine = engine
        elif engine_filter and engine_filter != "all":
            selected_engine = self.engines.get(engine_filter)
        matched_engines = self._engine_query(q) if q else []
        result: list[ObjectChain] = []
        for chain in self.ordered_chains():
            if selected_engine is not None and not self.chain_matches_engine(chain, selected_engine):
                continue
            if category and chain.category != category:
                continue
            if q:
                if matched_engines:
                    if not any(self.chain_matches_engine(chain, item) for item in matched_engines):
                        continue
                elif q not in self._chain_haystack(chain):
                    continue
            result.append(chain)
        return result

    # -- quick-reference rows -------------------------------------------
    def engine_reference_rows(self) -> list[tuple[str, ...]]:
        rows: list[tuple[str, ...]] = []
        for engine in self.ordered_engines():
            filters = engine.filters()
            filter_text = "\n".join(f"{item.name}: {item.syntax}" for item in filters)
            rows.append(
                (
                    f"{engine.name}\n{engine.id} · {engine.language}",
                    "\n".join(engine.probe_expressions()),
                    engine.comment_style(),
                    engine.concat("a", "b"),
                    engine.attr_access("obj", "attr"),
                    engine.function_call("fn", "args"),
                    filter_text,
                    engine.sandbox_notes(),
                )
            )
        return rows

    def transform_reverse_assumptions(self) -> dict[str, list[str]]:
        reverse: dict[str, list[str]] = {}
        for assumption in self.assumptions.values():
            for transform_id in assumption.recommended:
                reverse.setdefault(transform_id, []).append(assumption.name)
        return reverse

    def transform_reference_rows(self) -> list[tuple[str, ...]]:
        reverse = self.transform_reverse_assumptions()
        rows: list[tuple[str, ...]] = []
        for transform in self.ordered_transforms():
            assumptions = "、".join(reverse.get(transform.id, [])) or "（未直接推荐；可作为通用变形）"
            engines = "、".join("全部" if token == "*" else token for token in transform.engine_scope)
            contexts = "、".join("全部" if token == "*" else token for token in transform.context_scope)
            principle = transform.description
            if transform.applicable_when:
                principle += f"\n适用：{transform.applicable_when}"
            limitations = transform.risk_note or "请在授权环境核对语义。"
            limitations += f"\n范围：引擎 {engines}；上下文 {contexts}"
            if transform.requires:
                limitations += "；前置：" + "；".join(transform.requires)
            rows.append(
                (
                    f"{transform.name}\n{transform.id}",
                    transform.category,
                    transform.example,
                    principle,
                    assumptions,
                    limitations,
                )
            )
        return rows

    def chain_reference_rows(self) -> list[tuple[str, ...]]:
        rows: list[tuple[str, ...]] = []
        for chain in self.ordered_chains():
            engine = self.engines.get(chain.engine)
            engine_text = f"{engine.name}\n{chain.engine}" if engine else chain.engine
            prerequisites = "\n".join(chain.prerequisites) or "（无硬性声明；仍取决于应用配置）"
            steps = "\n".join(chain.steps)
            rows.append(
                (
                    f"{chain.name}\n{chain.id}",
                    engine_text,
                    CHAIN_CATEGORY_LABELS.get(chain.category, chain.category),
                    chain.engine_version,
                    chain.chain_skeleton,
                    prerequisites + "\n限制：" + chain.limitations,
                    "步骤：\n" + steps + "\n风险：" + chain.risk_note,
                )
            )
        return rows

    # -- fingerprints ----------------------------------------------------
    def fingerprint_hints(self, text: str) -> list[tuple[str, str]]:
        """Return ``(engine_name, matched_probe)`` hints without any inference."""

        if not text.strip():
            return []
        compact_text = re.sub(r"\s+", "", text)
        hints: list[tuple[str, str]] = []
        for engine in self.ordered_engines():
            for probe in engine.probe_expressions():
                compact_probe = re.sub(r"\s+", "", probe)
                if not compact_probe:
                    continue
                start = compact_text.find(compact_probe)
                matched = False
                while start >= 0:
                    before = compact_text[start - 1] if start > 0 else ""
                    after = compact_text[start + len(compact_probe)] if start + len(compact_probe) < len(compact_text) else ""
                    # Avoid treating {..} inside {{..}}, ${..}, %{..}, #{..},
                    # @{..}, *{..}, or a closing }}+ as the standalone Smarty
                    # single-brace family.
                    nested_open = compact_probe.startswith("{") and not compact_probe.startswith("{{")
                    nested_close = compact_probe.endswith("}") and not compact_probe.endswith("}}")
                    bad_open = nested_open and before in {"{", "$", "%", "#", "@", "*"}
                    bad_close = nested_close and after == "}"
                    if not (bad_open or bad_close):
                        matched = True
                        break
                    start = compact_text.find(compact_probe, start + 1)
                if matched:
                    hints.append((engine.name, probe))
                    break
        return hints

    # -- loading ---------------------------------------------------------
    def _override_engine(self, data: dict[str, Any]) -> None:
        engine_id = str(data.get("id", "")).strip()
        if not engine_id:
            raise ValueError("engine entry requires 'id'")
        existing = self.engines.get(engine_id)
        if existing is None:
            self.engines[engine_id] = make_yaml_engine({**data, "id": engine_id})
            self.engine_order.append(engine_id)
            return
        definition = existing.definition
        mapping = {
            "name": "name", "language": "language", "family": "family",
            "primary_open": "primary_open", "primary_close": "primary_close",
            "comment": "comment", "concat_pattern": "concat_pattern",
            "attr_pattern": "attr_pattern", "call_pattern": "call_pattern",
            "filter_profile": "filter_profile", "sandbox_text": "sandbox_text",
            "wrap_template": "wrap_template", "syntax_label_text": "syntax_label_text",
        }
        updates: dict[str, Any] = {}
        for key, field_name in mapping.items():
            if key in data and data[key] is not None:
                updates[field_name] = str(data[key])
        if "sandbox_notes" in data and data["sandbox_notes"] is not None:
            updates["sandbox_text"] = str(data["sandbox_notes"])
        for key, field_name in {
            "probe_exprs": "probe_exprs", "probes": "probe_exprs",
            "keywords": "keywords", "syntax_variants": "syntax_variants",
            "supported_syntaxes": "supported_syntaxes",
        }.items():
            if key in data and data[key] is not None:
                updates[field_name] = _as_tuple(data[key])
        if "filter_overrides" in data and data["filter_overrides"] is not None:
            updates["filter_overrides"] = dict(data["filter_overrides"])
        if "filters" in data and isinstance(data["filters"], dict):
            updates["filter_overrides"] = dict(data["filters"])
        new_definition = replace(definition, **updates)
        self.engines[engine_id] = ProfileEngine(new_definition)

    def _load_engine_entries(self, data: Any, source: str) -> None:
        for entry in self._entries(data, "engines", source):
            try:
                self._override_engine(entry)
            except Exception as error:  # user preset errors should not kill the TUI
                self.load_warnings.append(f"{source}: engine entry skipped: {_first_error_message(error)}")

    def _merge_template(self, existing: TemplatePreset | None, data: dict[str, Any]) -> TemplatePreset:
        if not isinstance(data, dict):
            raise ValueError("template entry must be a mapping")
        template_id = str(data.get("id", existing.id if existing else "")).strip()
        if not template_id:
            raise ValueError("template entry requires 'id'")
        base = existing
        def pick(key: str, default: Any) -> Any:
            if key in data and data[key] is not None:
                return data[key]
            if base is not None:
                return getattr(base, key)
            return default
        template = str(pick("template", ""))
        if not template:
            raise ValueError(f"template {template_id!r} requires 'template'")
        return TemplatePreset(
            id=template_id,
            name=str(pick("name", template_id)),
            category=str(pick("category", "自定义模板")),
            engine_scope=_as_tuple(pick("engine_scope", ("*",)), ("*",)),
            template=template,
            description=str(pick("description", "")),
            injection_use=str(pick("injection_use", "")),
            requires=_as_tuple(pick("requires", ()), ()),
            risk_note=str(pick("risk_note", "仅骨架/占位符；用户自行替换并核对授权范围。")),
            context_scope=_as_tuple(pick("context_scope", ("*",)), ("*",)),
        )

    def _load_template_entries(self, data: Any, source: str) -> None:
        for entry in self._entries(data, "templates", source):
            try:
                existing = self.templates.get(str(entry.get("id", ""))) if isinstance(entry, dict) else None
                template = self._merge_template(existing, entry)
                self.templates[template.id] = template
                if template.id not in self.template_order:
                    self.template_order.append(template.id)
            except Exception as error:
                self.load_warnings.append(f"{source}: template entry skipped: {_first_error_message(error)}")

    def _merge_strategy(self, existing: StrategyPreset | None, data: dict[str, Any]) -> StrategyPreset:
        if not isinstance(data, dict):
            raise ValueError("strategy entry must be a mapping")
        strategy_id = str(data.get("id", existing.id if existing else "")).strip()
        if not strategy_id:
            raise ValueError("strategy entry requires 'id'")
        base = existing
        def pick(key: str, default: Any) -> Any:
            if key in data and data[key] is not None:
                return data[key]
            if base is not None:
                return getattr(base, key)
            return default
        transform_ids = _as_tuple(pick("transform_ids", pick("transforms", ())), ())
        chain_ids = _as_tuple(pick("chain_ids", pick("chains", ())), ())
        context_steps_raw = data.get("context_steps") if isinstance(data.get("context_steps"), dict) else (base.context_steps if base else {})
        context_steps = {
            str(key): _as_tuple(value) for key, value in dict(context_steps_raw).items()
        }
        return StrategyPreset(
            id=strategy_id,
            name=str(pick("name", strategy_id)),
            description=str(pick("description", "")),
            applies_to=str(pick("applies_to", "自定义策略")),
            engine_scope=_as_tuple(pick("engine_scope", ("*",)), ("*",)),
            context_scope=_as_tuple(pick("context_scope", ("*",)), ("*",)),
            transform_ids=transform_ids,
            chain_ids=chain_ids,
            chain_apply=str(pick("chain_apply", "first")),
            probe_mode=str(pick("probe_mode", "")),
            inject_placeholder=str(pick("inject_placeholder", "")),
            context_steps=context_steps,
            notes=_as_tuple(pick("notes", ()), ()),
        )

    def _load_strategy_entries(self, data: Any, source: str) -> None:
        for entry in self._entries(data, "strategies", source):
            try:
                existing = self.strategies.get(str(entry.get("id", ""))) if isinstance(entry, dict) else None
                strategy = self._merge_strategy(existing, entry)
                self.strategies[strategy.id] = strategy
                if strategy.id not in self.strategy_order:
                    self.strategy_order.append(strategy.id)
            except Exception as error:
                self.load_warnings.append(f"{source}: strategy entry skipped: {_first_error_message(error)}")

    def _merge_chain(self, existing: ObjectChain | None, data: dict[str, Any]) -> ObjectChain:
        if not isinstance(data, dict):
            raise ValueError("chain entry must be a mapping")
        chain_id = str(data.get("id", existing.id if existing else "")).strip()
        if not chain_id:
            raise ValueError("chain entry requires 'id'")
        base = existing
        def pick(key: str, default: Any) -> Any:
            if key in data and data[key] is not None:
                return data[key]
            if base is not None:
                return getattr(base, key)
            return default
        skeleton = str(pick("chain_skeleton", ""))
        if not skeleton:
            raise ValueError(f"chain {chain_id!r} requires 'chain_skeleton'")
        declared = _as_tuple(pick("placeholder_names", ()), ())
        derived = _placeholder_names(skeleton)
        placeholders: list[str] = []
        for name in (*declared, *derived):
            if name not in placeholders:
                placeholders.append(name)
        engine = str(pick("engine", "")).strip()
        if not engine:
            raise ValueError(f"chain {chain_id!r} requires 'engine'")
        name = str(pick("name", chain_id))
        category = str(pick("category", "info_leak"))
        return make_chain(
            id=chain_id,
            engine=engine,
            name=name,
            category=category,
            chain_skeleton=skeleton,
            entry_object=str(pick("entry_object", "（未声明）")),
            steps=_as_tuple(pick("steps", ()), ()),
            engine_version=str(pick("engine_version", "未声明版本，需按目标环境核对")),
            prerequisites=_as_tuple(pick("prerequisites", ()), ()),
            limitations=str(pick("limitations", "未声明限制；请按目标版本、依赖与沙箱核对。")),
            placeholder_names=tuple(placeholders),
            risk_note=str(pick("risk_note", "仅骨架；请核对版本、前置条件与沙箱，不自动替换占位符。")),
            example_skeleton=str(pick("example_skeleton", "") or skeleton),
        )

    def _load_chain_entries(self, data: Any, source: str) -> None:
        for entry in self._entries(data, "chains", source):
            try:
                existing = self.chains.get(str(entry.get("id", ""))) if isinstance(entry, dict) else None
                chain = self._merge_chain(existing, entry)
                if chain.category not in CHAIN_CATEGORY_LABELS:
                    self.load_warnings.append(
                        f"{source}: chain {chain.id!r} uses unknown category {chain.category!r}; it remains loadable."
                    )
                self.chains[chain.id] = chain
                if chain.id not in self.chain_order:
                    self.chain_order.append(chain.id)
            except Exception as error:
                self.load_warnings.append(f"{source}: chain entry skipped: {_first_error_message(error)}")
                # A partially invalid custom chain should not leave a broken entry.

    def _load_transform_entries(self, data: Any, source: str) -> None:
        for entry in self._entries(data, "transforms", source):
            try:
                transform = make_custom_transform(entry)
                self.transforms[transform.id] = transform
                if transform.id not in self.transform_order:
                    self.transform_order.append(transform.id)
            except Exception as error:
                self.load_warnings.append(f"{source}: transform entry skipped: {_first_error_message(error)}")

    def _entries(self, data: Any, key: str, source: str) -> list[dict[str, Any]]:
        if data is None:
            return []
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            if key in data:
                entries = data[key]
            elif "id" in data:
                entries = [data]
            else:
                # Also accept a mapping keyed by entry id:
                # my-id: {name: ..., ...}
                entries = []
                for entry_id, value in data.items():
                    if isinstance(value, dict):
                        entries.append({"id": entry_id, **value})
        else:
            raise YamlError(f"{source}: expected a list or mapping at top level")
        if not isinstance(entries, list):
            raise YamlError(f"{source}: '{key}' must be a list")
        return entries

    def validate(self) -> None:
        transform_ids = set(self.transforms)
        chain_ids = set(self.chains)
        engine_ids = set(self.engines)
        families = {engine.family for engine in self.engines.values()}
        for assumption in self.assumptions.values():
            for item in assumption.recommended:
                if item not in transform_ids:
                    self.load_warnings.append(
                        f"assumption {assumption.id!r} recommends missing transform {item!r}"
                    )
            for item in assumption.conflicts:
                if item not in transform_ids:
                    self.load_warnings.append(
                        f"assumption {assumption.id!r} conflicts with missing transform {item!r}"
                    )
            for item in assumption.recommended_chains:
                if item not in chain_ids:
                    self.load_warnings.append(
                        f"assumption {assumption.id!r} recommends missing chain {item!r}"
                    )
        for context in self.contexts.values():
            for item in context.recommended_transforms:
                if item not in transform_ids:
                    self.load_warnings.append(f"context {context.id!r} recommends missing transform {item!r}")
        for strategy in self.strategies.values():
            for item in strategy.transform_ids:
                if item not in transform_ids:
                    self.load_warnings.append(f"strategy {strategy.id!r} references missing transform {item!r}")
            for item in strategy.chain_ids:
                if item not in chain_ids:
                    self.load_warnings.append(f"strategy {strategy.id!r} references missing chain {item!r}")
            for context_id, steps in strategy.context_steps.items():
                if context_id not in self.contexts:
                    self.load_warnings.append(
                        f"strategy {strategy.id!r} has unknown context step {context_id!r}"
                    )
                for item in steps:
                    if item not in transform_ids:
                        self.load_warnings.append(
                            f"strategy {strategy.id!r} references missing context transform {item!r}"
                        )
            for token in strategy.engine_scope:
                if token != "*" and token not in engine_ids and token not in families:
                    self.load_warnings.append(
                        f"strategy {strategy.id!r} has unknown engine scope token {token!r}"
                    )
        for template in self.templates.values():
            for token in template.engine_scope:
                if token != "*" and token not in engine_ids and token not in families:
                    self.load_warnings.append(
                        f"template {template.id!r} has unknown engine scope token {token!r}"
                    )
            for token in template.context_scope:
                if token != "*" and token not in self.contexts:
                    self.load_warnings.append(
                        f"template {template.id!r} has unknown context scope token {token!r}"
                    )
        for chain in self.chains.values():
            if chain.engine not in engine_ids:
                self.load_warnings.append(
                    f"chain {chain.id!r} targets unknown engine {chain.engine!r}; it is visible only with 'all engines' filter"
                )
            for placeholder in chain.placeholder_names:
                if "{" + placeholder + "}" not in chain.chain_skeleton:
                    self.load_warnings.append(
                        f"chain {chain.id!r} declares placeholder {placeholder!r} that is absent from the skeleton"
                    )


def _load_preset_file(registry: Registry, path: Path, kind: str) -> None:
    if not path.exists():
        return
    try:
        data = load_yaml_file(path)
    except Exception as error:
        registry.load_warnings.append(f"{path}: {_first_error_message(error)}")
        return
    source = str(path)
    try:
        if kind == "engines":
            registry._load_engine_entries(data, source)
        elif kind == "transforms":
            registry._load_transform_entries(data, source)
        elif kind == "templates":
            registry._load_template_entries(data, source)
        elif kind == "strategies":
            registry._load_strategy_entries(data, source)
        elif kind == "chains":
            registry._load_chain_entries(data, source)
    except Exception as error:
        registry.load_warnings.append(f"{source}: {_first_error_message(error)}")


def _candidate_preset_files(directory: Path) -> list[tuple[Path, str]]:
    result: list[tuple[Path, str]] = []
    for kind in ("engines", "transforms", "templates", "chains", "strategies"):
        for suffix in (".yaml", ".yml", ".json"):
            path = directory / f"{kind}{suffix}"
            if path.exists():
                result.append((path, kind))
                break
    return result


def load_registry(
    *,
    project_dir: Path | str | None = None,
    user_dir: Path | str | None = None,
) -> Registry:
    """Load built-ins, project presets and user presets in that order."""

    registry = Registry()
    project = Path(project_dir) if project_dir is not None else Path.cwd()
    user = Path(user_dir) if user_dir is not None else (Path.home() / ".ssti-tui")
    for directory in (project / "presets", user):
        try:
            if not directory.exists():
                continue
            for path, kind in _candidate_preset_files(directory):
                _load_preset_file(registry, path, kind)
        except Exception as error:
            registry.load_warnings.append(f"{directory}: {_first_error_message(error)}")
    registry.validate()
    return registry


__all__ = [
    "Registry",
    "load_registry",
    "CHAIN_CATEGORY_LABELS",
    "CHAIN_CATEGORY_ORDER",
    "TRANSFORM_CATEGORY_ORDER",
    "ASSUMPTION_CATEGORY_ORDER",
    "TEMPLATE_CATEGORY_ORDER",
]
