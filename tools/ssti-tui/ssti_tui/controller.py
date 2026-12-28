"""UI-independent application controller.

All state and behaviour of the desktop workbench live here: engine and
context switching, transform chains, templates, chains, strategies,
assumptions, recommendations, completion candidates, placeholder insertion,
syntax-equivalence replacement and command handling.  The CustomTkinter GUI
in :mod:`ssti_tui.app` only renders this state and forwards user input.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterable

from .chains import CHAIN_CATEGORY_LABELS
from .context_builder import build_context_result
from .editor import (
    find_placeholders,
    insert_skeleton_text,
    navigate_placeholder,
)
from .models import Assumption, ObjectChain, Recommendation, TemplateCandidate
from .pipeline import Pipeline
from .presets import (
    ASSUMPTION_CATEGORY_LABELS,
    ASSUMPTION_CATEGORY_ORDER,
    TEMPLATE_CATEGORY_ORDER,
)
from .recommender import Recommender
from .registry import Registry, load_registry
from .syntax import (
    context_scope_matches,
    convert_unsupported,
    detect_unsupported,
    scope_matches,
)
from .transforms import CATEGORY_ORDER as TRANSFORM_CATEGORY_ORDER

HELP_COMMANDS = (
    "命令：/engine <id|名称> · /context <id|名称> · /param <参数名> · "
    "/clear · /copy · /reference [engines|tech|chains] · /help"
)
HELP_KEYS = (
    "快捷键：Ctrl+C 复制当前变体 · Ctrl+F 搜索 · Ctrl+D 速查表 · "
    "Ctrl+R 替换为当前引擎写法 · Tab 接受补全/跳占位符 · Ctrl+Q 退出"
)

TRIGGERS = (
    "[[${",
    "__${",
    "{{",
    "${",
    "<%=",
    "<%",
    "#{",
    "@(",
    "%{",
    "{%",
    "*{",
    "@{",
)
CLOSING = {
    "[[${": "}]]",
    "__${": "}__",
    "{{": "}}",
    "${": "}",
    "<%=": "%>",
    "<%": "%>",
    "#{": "}",
    "@(": ")",
    "%{": "}",
    "{%": "%}",
    "*{": "}",
    "@{": "}",
}


def safe_dom_id(prefix: str, raw: str, used: set[str] | None = None) -> str:
    """Build a stable, readable id for list entries."""

    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", raw).strip("-") or "item"
    base = f"{prefix}{cleaned}"
    if used is None:
        return base
    candidate = base
    counter = 2
    while candidate in used:
        candidate = f"{base}-{counter}"
        counter += 1
    used.add(candidate)
    return candidate


def short(text: str, limit: int = 80) -> str:
    one_line = " ".join(text.split())
    if len(one_line) <= limit:
        return one_line
    return one_line[: limit - 1] + "…"


def placeholderize_filter_syntax(syntax: str) -> str:
    """Turn generic filter examples into reviewable placeholder skeletons."""

    result = syntax
    result = re.sub(r"(?<![A-Za-z0-9_])xs(?![A-Za-z0-9_])", "{LIST}", result)
    result = re.sub(r"(?<![A-Za-z0-9_])x(?![A-Za-z0-9_])", "{EXPR}", result)
    result = re.sub(r"(?<![A-Za-z0-9_])y(?![A-Za-z0-9_])", "{EXPR2}", result)
    return result


@dataclass(frozen=True)
class ViewItem:
    """One rendered row in a grouped list panel."""

    id: str
    title: str
    subtitle: str = ""
    tooltip: str = ""
    applied: bool = False
    mismatch: bool = False


@dataclass(frozen=True)
class CompletionInfo:
    trigger_start: int
    trigger: str
    partial: str
    candidates: tuple[TemplateCandidate, ...]


@dataclass
class CommandResult:
    """Side effects a GUI needs to perform after executing a slash command."""

    input_changed: bool = False
    selection: tuple[int, int] | None = None
    reference_requested: bool = False
    reference_tab: str | None = None
    copy_text: str | None = None


class SstiController:
    """Headless application state and behaviour for the SSTI workbench."""

    def __init__(
        self,
        *,
        registry: Registry | None = None,
        initial_engine: str = "jinja2",
        initial_context: str = "raw",
        project_dir: str | None = None,
        user_dir: str | None = None,
    ) -> None:
        self.registry = registry if registry is not None else load_registry(
            project_dir=project_dir, user_dir=user_dir
        )
        self._init_engine_state(initial_engine, initial_context)
        self.pipeline = Pipeline(self.registry)
        self.recommender = Recommender(self.registry)

        self.active_assumptions: set[str] = set()
        self.param_mode = False
        self.param_name = "name"
        self.search_query = ""
        self.chain_query = ""
        self.chain_category = ""
        self.chain_engine_filter = "current"
        self.active_strategy = None
        self.selected_chain_id: str | None = None

        self.input_text = ""
        self.placeholder_order: tuple[str, ...] = ()
        self.selection: tuple[int, int] = (0, 0)
        self.input_revision = 0
        self.current_variant = ""
        self.current_pipeline_result = None
        self.current_context_result = None
        self.preview_text = ""
        self.active_conflicts: list[str] = []
        self.inline_warning = ""
        self.replace_available = False
        self.fingerprint_text = "指纹线索：输入为空。"
        self.chain_detail_text = ""
        self.status_message = "就绪"
        self.status_text = ""
        self.last_copy_feedback = ""
        self._equivalence_changes: list[tuple[str, str]] = []
        self._equivalence_converted = ""
        self.engine_summary_left = ""
        self.engine_summary_full = ""
        self.refresh_generation = 0

        # Completion state.
        self._completion_candidates: list[TemplateCandidate] = []
        self._completion_trigger_start: int | None = None
        self._completion_trigger = ""
        self._completion_partial = ""
        self.completion_info: CompletionInfo | None = None

        if self.registry.load_warnings:
            self.status_message = (
                f"已加载（{len(self.registry.load_warnings)} 条预设警告，详见启动终端或参考说明）。"
            )
        else:
            self.status_message = "就绪：输入表达式，选择技术或策略；仅限授权测试。"
        self._rebuild_engine_summary()
        self.show_chain_detail(None)
        self.refresh_engine_dependent_views()

    # -- initial state ---------------------------------------------------
    def _init_engine_state(self, initial_engine: str, initial_context: str) -> None:
        engine_id = self.registry.resolve_engine(initial_engine)
        if engine_id is None:
            raise ValueError(
                f"未知引擎 {initial_engine!r}；可选: " + ", ".join(self.registry.engine_order)
            )
        context_id = self.registry.resolve_context(initial_context)
        if context_id is None:
            raise ValueError(
                f"未知上下文 {initial_context!r}；可选: " + ", ".join(self.registry.context_order)
            )
        self.engine = self.registry.get_engine(engine_id)
        self.context = self.registry.contexts[context_id]

    # -- option lists ----------------------------------------------------
    def engine_options(self) -> list[tuple[str, str]]:
        return [(engine.name, engine.id) for engine in self.registry.ordered_engines()]

    def context_options(self) -> list[tuple[str, str]]:
        return [
            (self.registry.contexts[context_id].name, context_id)
            for context_id in self.registry.context_order
            if context_id in self.registry.contexts
        ]

    def chain_engine_options(self) -> list[tuple[str, str]]:
        return [("当前引擎", "current"), ("全部引擎", "all")] + [
            (engine.name, engine.id) for engine in self.registry.ordered_engines()
        ]

    def chain_category_options(self) -> list[tuple[str, str]]:
        return [("全部类别", "all")] + [
            (label, category) for category, label in CHAIN_CATEGORY_LABELS.items()
        ]

    def assumption_groups(self) -> list[tuple[str, list[Assumption]]]:
        groups: list[tuple[str, list[Assumption]]] = []
        for category in ASSUMPTION_CATEGORY_ORDER:
            items = [
                self.registry.assumptions[assumption_id]
                for assumption_id in self.registry.assumption_order
                if assumption_id in self.registry.assumptions
                and self.registry.assumptions[assumption_id].category == category
            ]
            if items:
                groups.append((ASSUMPTION_CATEGORY_LABELS.get(category, category), items))
        return groups

    # -- engine/context switching ---------------------------------------
    def switch_engine(self, value: str, *, refresh: bool = True) -> bool:
        engine_id = self.registry.resolve_engine(value)
        if engine_id is None:
            self.status_message = f"未知引擎：{value}"
            self.update_status()
            return False
        changed = engine_id != self.engine.id
        self.engine = self.registry.get_engine(engine_id)
        self.active_strategy = None
        # The chain panel follows the current engine again after a switch.
        self.chain_engine_filter = "current"
        self.close_completion()
        if refresh:
            self.refresh_engine_dependent_views()
        if changed:
            self.status_message = f"已切换引擎：{self.engine.name}"
        self.update_status()
        return True

    def switch_context(self, value: str, *, refresh: bool = True) -> bool:
        context_id = self.registry.resolve_context(value)
        if context_id is None:
            self.status_message = f"未知上下文：{value}"
            self.update_status()
            return False
        self.context = self.registry.contexts[context_id]
        self.active_strategy = None
        self.close_completion()
        if refresh:
            self._refresh_inline_and_hints()
            self.refresh_preview_now()
            self.refresh_generation += 1
        self.status_message = f"已切换上下文：{self.context.name}"
        self.update_status()
        return True

    def refresh_engine_dependent_views(self) -> None:
        self._rebuild_engine_summary()
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.refresh_generation += 1

    # -- search / filters ------------------------------------------------
    def set_search_query(self, query: str) -> None:
        cleaned = query.strip()
        if cleaned == self.search_query:
            return
        self.search_query = cleaned
        self.refresh_generation += 1

    def set_chain_query(self, query: str) -> None:
        cleaned = query.strip()
        if cleaned == self.chain_query:
            return
        self.chain_query = cleaned
        self.refresh_generation += 1

    def set_chain_engine_filter(self, value: str) -> None:
        if value == self.chain_engine_filter:
            return
        self.chain_engine_filter = value
        self.status_message = "对象链引擎筛选已更新。"
        self.update_status()
        self.refresh_generation += 1

    def set_chain_category(self, value: str) -> None:
        target = "" if value in {"all", ""} else value
        if target == self.chain_category:
            return
        self.chain_category = target
        self.status_message = "对象链类别筛选已更新。"
        self.update_status()
        self.refresh_generation += 1

    def clear_chain_filters(self) -> None:
        self.chain_query = ""
        self.chain_category = ""
        self.chain_engine_filter = "current"
        self.status_message = "已清除对象链筛选条件。"
        self.update_status()
        self.refresh_generation += 1

    # -- parameter state -------------------------------------------------
    def set_param_mode(self, value: bool) -> None:
        value = bool(value)
        if value == self.param_mode:
            return
        self.param_mode = value
        self.status_message = "参数模式已开启。" if value else "参数模式已关闭。"
        self.refresh_preview_now()
        self.update_status()

    def set_param_name(self, value: str) -> None:
        cleaned = (value or "").strip() or "name"
        if cleaned == self.param_name:
            return
        self.param_name = cleaned
        self.refresh_preview_now()
        self.update_status()

    # -- input handling --------------------------------------------------
    def input_changed(self, text: str) -> None:
        """Called when the user edits the editor text."""

        self.input_text = text
        self.active_strategy = None
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.update_status()

    def clear_input(self) -> None:
        self.active_strategy = None
        self.close_completion()
        self.input_text = ""
        self.placeholder_order = ()
        self.selection = (0, 0)
        self.input_revision += 1
        self.status_message = "已清空输入区。"
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.update_status()
        self.refresh_generation += 1

    def replace_with_equivalent(self) -> bool:
        unsupported = detect_unsupported(self.input_text, self.engine)
        if not unsupported:
            self.status_message = "当前输入未检测到其他引擎专有的分隔符语法。"
            self.update_status()
            return False
        converted, changes = convert_unsupported(self.input_text, self.engine)
        if not changes:
            self.status_message = "检测到其他语法，但无法自动替换；请手工核对分隔符。"
            self.update_status()
            return False
        self.active_strategy = None
        self.close_completion()
        new_text, sel_start, sel_end, order = insert_skeleton_text(
            self.input_text,
            0,
            len(self.input_text),
            converted,
            (),
            replace=True,
        )
        self.input_text = new_text
        self.selection = (sel_start, sel_end)
        self.placeholder_order = order
        self.input_revision += 1
        self.status_message = (
            f"已按当前引擎 {self.engine.name} 替换语法骨架（仅分隔符，共 {len(changes)} 处；内部表达式需人工复核）。"
        )
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.update_status()
        self.refresh_generation += 1
        return True

    # -- assumptions -----------------------------------------------------
    def toggle_assumption(self, assumption_id: str, enabled: bool) -> bool:
        if enabled:
            if assumption_id in self.active_assumptions:
                return False
            self.active_assumptions.add(assumption_id)
            action = "已勾选"
        else:
            if assumption_id not in self.active_assumptions:
                return False
            self.active_assumptions.remove(assumption_id)
            action = "已取消"
        assumption = self.registry.assumptions.get(assumption_id)
        name = assumption.name if assumption else assumption_id
        self.refresh_preview_now()
        self.status_message = f"{action}过滤器假设『{name}』。"
        self.update_status()
        self.refresh_generation += 1
        return True

    # -- grouped list views ---------------------------------------------
    def transform_groups(self) -> list[tuple[str, list[ViewItem]]]:
        transforms = self.registry.transforms_for(self.engine, self.context.id, self.search_query)
        applied = set(self.pipeline.transform_ids)
        groups: dict[str, list[ViewItem]] = {}
        for transform in transforms:
            groups.setdefault(transform.category, []).append(ViewItem(
                id=transform.id,
                title=transform.name,
                subtitle=transform.description,
                tooltip=(
                    f"{transform.id} · {transform.category}\n{transform.description}\n"
                    f"适用：{transform.applicable_when}\n限制：{transform.risk_note}"
                ),
                applied=transform.id in applied,
                mismatch=(
                    not transform.matches_engine(self.engine)
                    or not transform.matches_context(self.context.id)
                ),
            ))
        ordered = [cat for cat in TRANSFORM_CATEGORY_ORDER if cat in groups]
        ordered += [cat for cat in groups if cat not in ordered]
        return [(category, groups[category]) for category in ordered]

    def template_groups(self) -> list[tuple[str, list[ViewItem]]]:
        templates = self.registry.templates_for(self.engine, self.context.id, self.search_query)
        groups: dict[str, list[ViewItem]] = {}
        for template in templates:
            groups.setdefault(template.category, []).append(ViewItem(
                id=template.id,
                title=template.name,
                subtitle=template.description,
                tooltip=(
                    f"{template.id}\n{template.description}\n"
                    f"用途：{template.injection_use}\n限制：{template.risk_note}"
                ),
            ))
        ordered = [cat for cat in TEMPLATE_CATEGORY_ORDER if cat in groups]
        ordered += [cat for cat in groups if cat not in ordered]
        return [(category, groups[category]) for category in ordered]

    def chain_matches_global_search(self, chain: ObjectChain, query: str) -> bool:
        if not query:
            return True
        needle = query.strip().lower()
        if not needle:
            return True
        return needle in self.registry._chain_haystack(chain)

    def visible_chains(self) -> list[ObjectChain]:
        chains = self.registry.chains_for(
            self.engine,
            engine_filter=self.chain_engine_filter,
            query=self.chain_query,
            category=self.chain_category,
        )
        if self.search_query.strip():
            chains = [
                chain for chain in chains
                if self.chain_matches_global_search(chain, self.search_query)
            ]
        return chains

    def chain_groups(self) -> list[tuple[str, list[ViewItem]]]:
        chains = self.visible_chains()
        groups: dict[str, list[ViewItem]] = {}
        for chain in chains:
            engine_name = (
                self.registry.engines[chain.engine].name
                if chain.engine in self.registry.engines
                else chain.engine
            )
            category = CHAIN_CATEGORY_LABELS.get(chain.category, chain.category)
            group = (
                f"{engine_name} · {category}"
                if self.chain_engine_filter != "current"
                else category
            )
            risk = " / ".join(chain.risk_tags())
            groups.setdefault(group, []).append(ViewItem(
                id=chain.id,
                title=chain.name,
                subtitle=f"{chain.engine_version} · {risk}",
                tooltip=(
                    f"{chain.id}\n入口：{chain.entry_object}\n"
                    f"前置：{'；'.join(chain.prerequisites) or '无硬性声明'}\n"
                    f"限制：{chain.limitations}\n风险：{chain.risk_note}"
                ),
                applied=chain.id == self.selected_chain_id,
            ))
        return list(groups.items())

    def chain_filter_info(self) -> str:
        chains = self.visible_chains()
        if self.chain_engine_filter == "all":
            scope = "全部引擎"
        elif self.chain_engine_filter == "current":
            scope = self.engine.name
        else:
            scope = self.registry.engine_names().get(
                self.chain_engine_filter, self.chain_engine_filter
            )
        category_label = CHAIN_CATEGORY_LABELS.get(self.chain_category, "全部类别")
        return f"{scope} · {category_label} · {len(chains)} 条链"

    def _strategy_haystack(self, strategy) -> str:
        parts = [
            strategy.id,
            strategy.name,
            strategy.description,
            strategy.applies_to,
            " ".join(strategy.notes),
        ]
        for token in strategy.engine_scope:
            if token in self.registry.engines:
                parts.append(self.registry.engines[token].name)
            else:
                parts.append(token)
        for chain_id in strategy.chain_ids:
            chain = self.registry.get_chain(chain_id)
            if chain is not None:
                parts.append(chain.name + " " + chain.id)
        for transform_id in strategy.transform_ids:
            transform = self.registry.get_transform(transform_id)
            if transform is not None:
                parts.append(transform.name + " " + transform.id)
        return "\n".join(parts).lower()

    def strategy_groups(self) -> list[tuple[str, list[ViewItem]]]:
        strategies = self.registry.ordered_strategies()
        query = self.search_query.strip().lower()
        if query:
            strategies = [
                strategy for strategy in strategies
                if query in self._strategy_haystack(strategy)
            ]
        groups: dict[str, list[ViewItem]] = {"对象链策略": [], "变形与探测策略": []}
        for strategy in strategies:
            engine_ok = scope_matches(strategy.engine_scope, self.engine)
            context_ok = context_scope_matches(strategy.context_scope, self.context.id)
            mismatch = not (engine_ok and context_ok)
            references = []
            for transform_id in strategy.transform_ids:
                transform = self.registry.get_transform(transform_id)
                references.append(transform.name if transform else transform_id)
            for chain_id in strategy.chain_ids:
                chain = self.registry.get_chain(chain_id)
                references.append(chain.name if chain else chain_id)
            groups["对象链策略" if strategy.chain_ids else "变形与探测策略"].append(ViewItem(
                id=strategy.id,
                title=strategy.name,
                subtitle=strategy.applies_to,
                tooltip=(
                    f"{strategy.id}\n{strategy.description}\n适用：{strategy.applies_to}\n"
                    f"步骤：{' → '.join(references) or '直接生成骨架/输入替换'}\n"
                    f"说明：{'；'.join(strategy.notes)}"
                ),
                mismatch=mismatch,
            ))
        return [(heading, items) for heading, items in groups.items() if items]

    def applied_chain_items(self) -> list[ViewItem]:
        items: list[ViewItem] = []
        for index, transform_id in enumerate(self.pipeline.transform_ids):
            transform = self.registry.get_transform(transform_id)
            name = transform.name if transform else f"未知技术 {transform_id}"
            mismatch = transform is not None and (
                not transform.matches_engine(self.engine)
                or not transform.matches_context(self.context.id)
            )
            items.append(ViewItem(
                id=str(index),
                title=f"{index + 1}. {name}{'  ⚠' if mismatch else ''}  ×",
                tooltip="单击移除这一步；后续步骤会从原始输入重新计算。",
                applied=True,
                mismatch=mismatch,
            ))
        return items

    def recommendations(self) -> tuple[list[Recommendation], list[Recommendation], list[str]]:
        transform_recs = self.recommender.recommend_transforms(
            self.engine.id,
            self.context.id,
            self.active_assumptions,
            self.pipeline.transform_ids,
        )
        chain_recs = self.recommender.recommend_chains(self.engine.id, self.active_assumptions)
        return transform_recs, chain_recs, list(self.active_conflicts)

    # -- transform actions ----------------------------------------------
    def toggle_transform(self, transform_id: str) -> bool:
        transform = self.registry.get_transform(transform_id)
        if transform is None:
            self.status_message = f"未知技术：{transform_id}"
            self.update_status()
            return False
        self.active_strategy = None
        if transform_id in self.pipeline.transform_ids:
            self.pipeline.remove(transform_id)
            message = f"已移除技术：{transform.name}"
        else:
            self.pipeline.add(transform_id)
            message = f"已应用技术：{transform.name}"
            if not transform.matches_engine(self.engine):
                message += f"（⚠ 不在当前引擎 {self.engine.name} 的声明范围内）"
            if not transform.matches_context(self.context.id):
                message += f"（⚠ 不在当前上下文 {self.context.name} 的声明范围内）"
        self.close_completion()
        self.status_message = message
        self.refresh_preview_now()
        self.update_status()
        self.refresh_generation += 1
        return True

    def remove_step(self, index: int) -> bool:
        transform_id = (
            self.pipeline.transform_ids[index]
            if 0 <= index < len(self.pipeline.transform_ids)
            else None
        )
        if transform_id is None:
            return False
        transform = self.registry.get_transform(transform_id)
        name = transform.name if transform else transform_id
        self.pipeline.remove_at(index)
        self.active_strategy = None
        self.close_completion()
        self.status_message = (
            f"已移除第 {index + 1} 步『{name}』；后续步骤已从原始输入重新计算。"
        )
        self.refresh_preview_now()
        self.update_status()
        self.refresh_generation += 1
        return True

    # -- templates / chains ---------------------------------------------
    def insert_template(self, template_id: str, selection_start: int | None = None, selection_end: int | None = None) -> bool:
        template = self.registry.get_template(template_id)
        if template is None:
            self.status_message = f"未知模板：{template_id}"
            self.update_status()
            return False
        if selection_start is None:
            selection_start = len(self.input_text)
        if selection_end is None:
            selection_end = selection_start
        self.active_strategy = None
        self.close_completion()
        new_text, sel_start, sel_end, order = insert_skeleton_text(
            self.input_text,
            selection_start,
            selection_end,
            template.template,
        )
        self.input_text = new_text
        self.selection = (sel_start, sel_end)
        self.placeholder_order = order
        self.input_revision += 1
        self.status_message = f"已插入模板『{template.name}』（占位符未替换；Tab 跳到下一个）"
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.update_status()
        self.refresh_generation += 1
        return True

    def build_chain_detail(self, chain: ObjectChain | None) -> str:
        if chain is None:
            return (
                "利用链速查：点击左侧对象链查看版本、步骤、前置条件与限制。\n"
                "链骨架仅含占位符；不自动填入命令、文件路径或索引。"
            )
        engine_name = (
            self.registry.engines[chain.engine].name
            if chain.engine in self.registry.engines
            else chain.engine
        )
        lines: list[str] = []
        lines.append(f"对象链：{chain.name}")
        lines.append(f"ID：{chain.id}    引擎：{engine_name} / {chain.engine}")
        lines.append(
            f"类别：{CHAIN_CATEGORY_LABELS.get(chain.category, chain.category)}    "
            f"风险标签：{'、'.join(chain.risk_tags())}"
        )
        lines.append(f"版本：{chain.engine_version}")
        lines.append(f"入口对象：{chain.entry_object}")
        if chain.prerequisites:
            lines.append("⚠ 前置条件需人工核对（本工具不知道目标配置）：")
            for item in chain.prerequisites:
                lines.append("  - " + item)
        else:
            lines.append("前置条件：未声明；仍取决于应用配置、版本与沙箱。")
        lines.append("步骤：")
        for index, item in enumerate(chain.steps, 1):
            lines.append(f"  {index}. {item}")
        lines.append("限制：" + chain.limitations)
        lines.append("风险说明：" + chain.risk_note)
        lines.append("骨架：")
        lines.append(chain.chain_skeleton)
        lines.append(
            "占位符（Tab 顺序）："
            + ("、".join("{" + name + "}" for name in chain.placeholder_names) or "无")
        )
        lines.append("脱敏示例骨架：" + chain.example_skeleton)
        return "\n".join(lines)

    def show_chain_detail(self, chain: ObjectChain | None) -> None:
        self.chain_detail_text = self.build_chain_detail(chain)

    def select_chain_detail(self, chain_id: str | None) -> None:
        chain = self.registry.get_chain(chain_id) if chain_id else None
        self.selected_chain_id = chain.id if chain is not None else None
        self.show_chain_detail(chain)

    def insert_chain(self, chain_id: str, selection_start: int | None = None, selection_end: int | None = None) -> bool:
        chain = self.registry.get_chain(chain_id)
        if chain is None:
            self.status_message = f"未知对象链：{chain_id}"
            self.update_status()
            return False
        if selection_start is None:
            selection_start = len(self.input_text)
        if selection_end is None:
            selection_end = selection_start
        self.active_strategy = None
        self.selected_chain_id = chain.id
        self.close_completion()
        new_text, sel_start, sel_end, order = insert_skeleton_text(
            self.input_text,
            selection_start,
            selection_end,
            chain.chain_skeleton,
            chain.placeholder_names,
        )
        self.input_text = new_text
        self.selection = (sel_start, sel_end)
        self.placeholder_order = order
        self.input_revision += 1
        if chain.placeholder_names:
            message = (
                f"已插入对象链『{chain.name}』；{len(chain.placeholder_names)} 个占位符保持未替换（Tab 跳转）"
            )
        else:
            message = f"已插入说明性条目『{chain.name}』（无占位符）"
        self.show_chain_detail(chain)
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.status_message = message
        self.update_status()
        self.refresh_generation += 1
        return True

    # -- strategies ------------------------------------------------------
    def apply_strategy(
        self,
        strategy_id: str,
        selection_start: int | None = None,
        selection_end: int | None = None,
    ) -> bool:
        strategy = self.registry.get_strategy(strategy_id)
        if strategy is None:
            self.status_message = f"未知策略：{strategy_id}"
            self.update_status()
            return False
        # Single-engine chain strategies switch engine/context automatically.
        if len(strategy.engine_scope) == 1 and strategy.engine_scope[0] in self.registry.engines:
            target_engine = strategy.engine_scope[0]
            if target_engine != self.engine.id:
                self.switch_engine(target_engine, refresh=False)
        if len(strategy.context_scope) == 1 and strategy.context_scope[0] in self.registry.contexts:
            target_context = strategy.context_scope[0]
            if target_context != self.context.id:
                self.switch_context(target_context, refresh=False)

        context_not_applicable = (
            bool(strategy.context_steps) and self.context.id not in strategy.context_steps
        )
        if strategy.context_steps:
            if context_not_applicable:
                transform_ids: tuple[str, ...] = ()
            else:
                transform_ids = strategy.context_steps.get(
                    self.context.id, strategy.transform_ids
                )
        else:
            transform_ids = strategy.transform_ids
        self.pipeline.set_chain(transform_ids)
        self.close_completion()
        self.selected_chain_id = None
        replace_input: str | None = None
        placeholder_order: tuple[str, ...] = ()
        selected_chain: ObjectChain | None = None
        if strategy.probe_mode == "current":
            probes = self.engine.probe_expressions()
            replace_input = probes[0] if probes else "{{7*7}}"
        elif strategy.probe_mode == "all":
            lines = []
            for engine in self.registry.ordered_engines():
                probes = engine.probe_expressions()
                if probes:
                    lines.append(f"[{engine.name}] {probes[0]}")
            replace_input = "\n".join(lines)
        elif strategy.inject_placeholder:
            placeholder = "{" + strategy.inject_placeholder + "}"
            replace_input = self.engine.wrap_expression(placeholder)
            placeholder_order = (strategy.inject_placeholder,)
        elif strategy.chain_ids and strategy.chain_apply in {"first", "all"}:
            chains = [self.registry.get_chain(chain_id) for chain_id in strategy.chain_ids]
            chains = [chain for chain in chains if chain is not None]
            if chains:
                selected_chain = chains[0]
                self.selected_chain_id = chains[0].id
                if strategy.chain_apply == "all":
                    replace_input = "\n\n".join(chain.chain_skeleton for chain in chains)
                    placeholder_order = ()
                else:
                    replace_input = chains[0].chain_skeleton
                    placeholder_order = chains[0].placeholder_names
        if replace_input is not None:
            new_text, sel_start, sel_end, order = insert_skeleton_text(
                self.input_text,
                0,
                len(self.input_text),
                replace_input,
                placeholder_order,
                replace=True,
            )
            self.input_text = new_text
            self.selection = (sel_start, sel_end)
            self.placeholder_order = order
            self.input_revision += 1
        self.active_strategy = strategy
        if selected_chain is not None:
            self.show_chain_detail(selected_chain)
        self.refresh_engine_dependent_views()
        if context_not_applicable:
            self.status_message = (
                f"策略『{strategy.name}』声明只适用于特定上下文；当前上下文『{self.context.name}』不在其中，未应用变形。"
            )
        elif replace_input is not None:
            self.status_message = (
                f"已应用策略『{strategy.name}』并生成骨架（占位符保持未替换，Tab 跳转）。"
            )
        else:
            chain_text = " + ".join(transform_ids) if transform_ids else "无变形步骤"
            self.status_message = f"已应用策略『{strategy.name}』：{chain_text}。"
        self.update_status()
        return True

    # -- engine summary / notifications ---------------------------------
    def engine_summary_text(self, *, full: bool) -> str:
        engine = self.engine
        filters = engine.filters()
        lines: list[str] = []
        lines.append(f"{engine.name}  ·  {engine.id}  ·  {engine.language}")
        lines.append(f"常见语法：{engine.syntax_label()}")
        probes = engine.probe_expressions()
        lines.append(
            "探测表达式：" + ("  |  ".join(probes[:4]) + (" …" if len(probes) > 4 else ""))
        )
        lines.append(f"注释：{engine.comment_style()}")
        lines.append(f"字符串连接：{engine.concat('a', 'b')}")
        lines.append(f"属性访问：{engine.attr_access('obj', 'attr')}")
        lines.append(f"函数调用：{engine.function_call('fn', 'args')}")
        shown_filters = filters if full else filters[:6]
        lines.append("过滤器/函数语法" + ("" if full else "（前 6 类）") + "：")
        for item in shown_filters:
            lines.append(f"  {item.name}：{item.syntax}")
        if not full and len(filters) > len(shown_filters):
            lines.append(f"  …其余 {len(filters) - len(shown_filters)} 类见“速查”完整表")
        sandbox = engine.sandbox_notes()
        if not full and len(sandbox) > 160:
            sandbox = sandbox[:159] + "…"
        lines.append("沙箱/限制：" + sandbox)
        return "\n".join(lines)

    def _rebuild_engine_summary(self) -> None:
        self.engine_summary_left = self.engine_summary_text(full=False)
        self.engine_summary_full = self.engine_summary_text(full=True)

    def _refresh_inline_and_hints(self) -> None:
        text = self.input_text
        unsupported = detect_unsupported(text, self.engine)
        converted, changes = convert_unsupported(text, self.engine)
        self._equivalence_changes = changes
        self._equivalence_converted = converted
        warning = ""
        if unsupported:
            first = unsupported[0]
            if changes:
                old, new = changes[0]
                extra = f"（另有 {len(changes) - 1} 处同类语法）" if len(changes) > 1 else ""
                warning = (
                    f"⚠ 检测到 {first.pattern.label}；当前引擎常见语法为 {self.engine.syntax_label()}"
                    f"（{self.engine.name}）。建议：{new}{extra}"
                )
            else:
                warning = (
                    f"⚠ 检测到 {unsupported[0].pattern.label}；当前引擎常见语法为 "
                    f"{self.engine.syntax_label()}（{self.engine.name}），无法自动给出分隔符替换。"
                )
        self.inline_warning = warning
        self.replace_available = bool(unsupported and changes)
        self.inline_status = (
            warning if warning else "语法检查：未发现其他引擎的专有分隔符。"
        )

        hints = self.registry.fingerprint_hints(text)
        if hints:
            hint_lines = ["指纹线索（仅提示，不构成目标判定；本工具不发送探测请求）："]
            for engine_name, probe in hints[:10]:
                hint_lines.append(f"  • {engine_name}：{probe}")
            if len(hints) > 10:
                hint_lines.append(f"  …另有 {len(hints) - 10} 个引擎的探测表达式匹配")
            self.fingerprint_text = "\n".join(hint_lines)
        elif text.strip():
            self.fingerprint_text = "指纹线索：输入与内置常见探测表达式均不完全匹配（不构成目标判定）。"
        else:
            self.fingerprint_text = "指纹线索：输入为空。"

    def update_status(self) -> None:
        engine = getattr(self, "engine", None)
        context = getattr(self, "context", None)
        if engine is None or context is None:
            return
        pipeline_ids = getattr(getattr(self, "pipeline", None), "transform_ids", [])
        variant = getattr(self, "current_variant", "")
        parts = [
            f"引擎 {engine.name}",
            f"上下文 {context.name}",
            f"已应用技术 {len(pipeline_ids)}",
            f"过滤器假设 {len(self.active_assumptions)} 项",
            f"变体长度 {len(variant)} 字符",
        ]
        if self.param_mode:
            parts.append(f"参数模式 开（{self.param_name or 'name'}）")
        if self.inline_warning:
            parts.append(self.inline_warning)
        if self.active_conflicts:
            parts.append(
                f"⚠ 冲突/提示 {len(self.active_conflicts)} 条："
                + short(self.active_conflicts[0], 70)
            )
        parts.append("状态: " + self.status_message)
        self.status_text = " | ".join(parts)

    # -- preview ---------------------------------------------------------
    def _strategy_reference_lines(self) -> list[str]:
        strategy = self.active_strategy
        if strategy is None:
            return []
        lines = [f"策略：{strategy.name} — {strategy.description}", f"适用：{strategy.applies_to}"]
        if strategy.engine_scope != ("*",):
            lines.append("引擎范围：" + "、".join(strategy.engine_scope))
        if strategy.notes:
            for note in strategy.notes:
                lines.append("提示：" + note)
        if strategy.chain_ids:
            lines.append("引用对象链（仅骨架，不自动替换占位符）：")
            for chain_id in strategy.chain_ids:
                chain = self.registry.get_chain(chain_id)
                if chain is None:
                    lines.append(f"- {chain_id}（⚠ 当前预设中不存在）")
                    continue
                prereq = "；".join(chain.prerequisites) or "无硬性声明"
                lines.append(f"- {chain.name} [{chain.engine} · {chain.engine_version}]")
                lines.append(f"  骨架：{chain.chain_skeleton}")
                lines.append(f"  前提供核对：{prereq}")
                lines.append(f"  限制：{chain.limitations}")
                lines.append(f"  风险：{chain.risk_note}")
        return lines

    def build_preview_text(self, result, context_result, conflicts: list[str]) -> str:
        lines: list[str] = []
        lines.append(
            f"引擎：{self.engine.name}（{self.engine.id} · {self.engine.language}）    "
            f"上下文：{self.context.name}"
        )
        lines.append(f"输入：{self.input_text if self.input_text else '（空）'}")
        if self.pipeline.transform_ids:
            chain = " → ".join(
                f"[{index + 1}] {step.name}" for index, step in enumerate(result.steps)
            )
            lines.append("技术链：" + chain)
        else:
            lines.append("技术链：（未应用技术）")
        lines.append("")
        if result.steps:
            lines.append("逐级中间结果（每一步都基于上一步输出）：")
            for step in result.steps:
                change = "已变化" if step.changed else "未变化"
                lines.append(f"[{step.index + 1}] {step.name} · {step.transform_id} · {change}")
                lines.append("  输入：" + (step.before if step.before else "（空）"))
                lines.append("  输出：" + (step.after if step.after else "（空）"))
                if step.note:
                    lines.append("  说明：" + step.note)
            lines.append("")
        if result.warnings:
            lines.append("流程警告：")
            for warning in result.warnings:
                lines.append("  ⚠ " + warning)
            lines.append("")
        lines.append(f"上下文：{self.context.name} — {self.context.description}")
        if self.param_mode:
            lines.append(f"参数模式：开启（参数名 {self.param_name or 'name'}）")
        else:
            lines.append("参数模式：关闭")
        for note in context_result.notes:
            lines.append("  · " + note)
        if self.param_mode:
            lines.append("参数形态（占位，未发送）：")
            for label, shape in context_result.parameter_shapes:
                lines.append(f"  {label}: {shape}")
        lines.append("")
        lines.append("当前变体（Ctrl+C / 复制按钮复制此文本）：")
        lines.append(context_result.final_text if context_result.final_text else "（空）")
        if conflicts:
            lines.append("")
            lines.append("警告：")
            for message in conflicts:
                lines.append("  ⚠ " + message)
        strategy_lines = self._strategy_reference_lines()
        if strategy_lines:
            lines.append("")
            lines.extend(strategy_lines)
        return "\n".join(lines)

    def refresh_preview_now(self) -> None:
        result = self.pipeline.run(self.input_text, self.engine)
        context_result = build_context_result(
            self.context,
            result.final_text,
            engine_name=self.engine.name,
            param_name=self.param_name,
            param_mode=self.param_mode,
        )
        messages = self.recommender.conflict_messages(
            self.engine.id,
            self.context.id,
            self.active_assumptions,
            self.pipeline.transform_ids,
            final_text=context_result.final_text,
        )
        self.current_pipeline_result = result
        self.current_context_result = context_result
        self.current_variant = context_result.final_text
        self.active_conflicts = messages
        self.preview_text = self.build_preview_text(result, context_result, messages)
        self.update_status()

    # -- clipboard -------------------------------------------------------
    def prepare_copy(self) -> str | None:
        variant = self.current_variant
        if not variant:
            self.status_message = "当前变体为空，没有可复制内容。"
            self.update_status()
            return None
        self.last_copy_feedback = f"已复制 {len(variant)} 字符"
        self.status_message = f"已复制当前变体（{len(variant)} 字符）。"
        self.update_status()
        return variant

    # -- autocomplete ----------------------------------------------------
    def close_completion(self) -> None:
        self._completion_candidates = []
        self._completion_trigger_start = None
        self._completion_trigger = ""
        self._completion_partial = ""
        self.completion_info = None

    @property
    def completion_candidates(self) -> list[TemplateCandidate]:
        return self._completion_candidates

    def detect_completion_trigger(
        self, text: str, cursor_offset: int
    ) -> tuple[int, str, str] | None:
        head = text[: max(0, min(cursor_offset, len(text)))]
        best: tuple[int, str] | None = None
        for trigger in TRIGGERS:
            position = head.rfind(trigger)
            if position < 0:
                continue
            candidate = (position, trigger)
            if best is None:
                best = candidate
            elif position > best[0] or (
                position == best[0] and len(trigger) > len(best[1])
            ):
                best = candidate
        if best is None:
            return None
        position, trigger = best
        partial = head[position + len(trigger):]
        closing = CLOSING.get(trigger, "")
        if len(partial) > 72 or "\n" in partial:
            return None
        if closing and closing in partial:
            return None
        return position, trigger, partial

    def build_completion_candidates(self, partial: str) -> list[TemplateCandidate]:
        engine = self.engine
        needle = partial.strip().lower()
        candidates: list[TemplateCandidate] = []
        seen: set[tuple[str, str]] = set()

        def add(
            label: str,
            insert: str,
            kind: str,
            detail: str = "",
            replace_trigger: bool = True,
        ) -> None:
            key = (insert, kind)
            if key in seen:
                return
            if needle and needle not in (label + "\n" + insert + "\n" + detail).lower():
                return
            seen.add(key)
            candidates.append(TemplateCandidate(
                label=label,
                insert=insert,
                kind=kind,
                detail=detail,
                replace_trigger=replace_trigger,
            ))

        for probe in engine.probe_expressions():
            add(f"探测 {probe}", probe, "探测", "引擎常见探测表达式")
        for variant in engine.syntax_variants():
            add(f"语法 {variant}", variant, "语法", "当前引擎语法的骨架")
        for filter_preset in engine.filters():
            snippet = placeholderize_filter_syntax(filter_preset.syntax)
            add(
                f"过滤器 {filter_preset.name} · {snippet}",
                snippet,
                "过滤器",
                filter_preset.description,
            )
        try:
            templates = self.registry.templates_for(engine, self.context.id)
        except Exception:
            templates = []
        for template in templates[:18]:
            add(f"模板 {template.name}", template.template, "模板", template.description)
        for keyword in engine.keywords():
            add(
                f"关键字 {keyword}",
                keyword,
                "关键字",
                "当前引擎关键字/内置对象",
                replace_trigger=False,
            )
        return candidates[:120]

    def completion_for(self, text: str, cursor_offset: int) -> CompletionInfo | None:
        detected = self.detect_completion_trigger(text, cursor_offset)
        if detected is None:
            self.close_completion()
            return None
        trigger_start, trigger, partial = detected
        candidates = self.build_completion_candidates(partial)
        if not candidates:
            self.close_completion()
            return None
        self._completion_candidates = candidates
        self._completion_trigger_start = trigger_start
        self._completion_trigger = trigger
        self._completion_partial = partial
        self.completion_info = CompletionInfo(
            trigger_start=trigger_start,
            trigger=trigger,
            partial=partial,
            candidates=tuple(candidates),
        )
        return self.completion_info

    def accept_completion(
        self,
        option_index: int | None,
        text: str,
        cursor_offset: int,
        *,
        selection_start: int | None = None,
        selection_end: int | None = None,
    ) -> tuple[str, int, int, tuple[str, ...]] | None:
        if not self._completion_candidates:
            return None
        if option_index is None:
            option_index = 0
        if option_index < 0 or option_index >= len(self._completion_candidates):
            return None
        candidate = self._completion_candidates[option_index]
        cursor_offset = max(0, min(cursor_offset, len(text)))
        if candidate.replace_trigger:
            start = (
                self._completion_trigger_start
                if self._completion_trigger_start is not None
                else cursor_offset
            )
            start = max(0, min(start, len(text)))
            region_start, region_end = start, max(start, cursor_offset)
        else:
            if selection_start is None:
                selection_start = cursor_offset
            if selection_end is None:
                selection_end = selection_start
            region_start = max(0, min(selection_start, len(text)))
            region_end = max(0, min(selection_end, len(text)))
            if region_end < region_start:
                region_start, region_end = region_end, region_start
        new_text, sel_start, sel_end, order = insert_skeleton_text(
            text,
            region_start,
            region_end,
            candidate.insert,
        )
        self.input_text = new_text
        self.selection = (sel_start, sel_end)
        self.placeholder_order = order
        self.input_revision += 1
        self.close_completion()
        self._refresh_inline_and_hints()
        self.refresh_preview_now()
        self.update_status()
        return new_text, sel_start, sel_end, order

    def navigate_placeholders(
        self, cursor_offset: int, direction: int, ordered_names: Iterable[str] | None = None
    ) -> tuple[int, int] | None:
        names = self.placeholder_order if ordered_names is None else tuple(ordered_names)
        return navigate_placeholder(self.input_text, cursor_offset, names, direction)

    def current_placeholders(self):
        return find_placeholders(self.input_text, self.placeholder_order)

    # -- commands --------------------------------------------------------
    def execute_command(
        self,
        command: str,
        selection_start: int | None = None,
        selection_end: int | None = None,
    ) -> CommandResult:
        raw = command.strip()
        result = CommandResult()
        if not raw:
            return result
        self.status_message = ""
        if not raw.startswith("/"):
            self.status_message = "命令需以 / 开头；输入 /help 查看可用命令。"
            self.update_status()
            return result
        parts = raw.split(maxsplit=1)
        name = parts[0].lower()
        argument = parts[1].strip() if len(parts) > 1 else ""
        if name == "/engine":
            if not argument:
                self.status_message = "用法：/engine <引擎id或名称>，例如 /engine jinja2"
            else:
                self.switch_engine(argument)
        elif name == "/context":
            if not argument:
                self.status_message = "用法：/context <上下文id或名称>，例如 /context json"
            else:
                self.switch_context(argument)
        elif name == "/param":
            self.param_name = argument or "name"
            self.status_message = f"参数名已设为 {self.param_name}。"
            self.refresh_preview_now()
        elif name == "/clear":
            self.clear_input()
            result.input_changed = True
            result.selection = self.selection
        elif name == "/copy":
            result.copy_text = self.prepare_copy()
        elif name == "/reference":
            mapping = {
                "engines": "ref-engines",
                "engine": "ref-engines",
                "tech": "ref-tech",
                "chains": "ref-chains",
                "chain": "ref-chains",
            }
            result.reference_requested = True
            result.reference_tab = mapping.get(argument.lower(), None)
        elif name in {"/help", "/?"}:
            self.status_message = HELP_COMMANDS + " | " + HELP_KEYS
        else:
            self.status_message = f"未知命令：{name}；输入 /help 查看可用命令。"
        self.update_status()
        return result

    # -- reference / compare helpers ------------------------------------
    def format_chain_compare(self, chain_id: str | None) -> str:
        if not chain_id or chain_id == "none":
            return "未选择或未找到对象链。"
        chain = self.registry.get_chain(chain_id)
        if chain is None:
            return "未选择或未找到对象链。"
        engine_name = (
            self.registry.engines[chain.engine].name
            if chain.engine in self.registry.engines
            else chain.engine
        )
        lines = [
            chain.name,
            f"ID：{chain.id}",
            f"引擎：{engine_name} / {chain.engine}",
            f"类别：{CHAIN_CATEGORY_LABELS.get(chain.category, chain.category)}",
            f"适用版本：{chain.engine_version}",
            f"入口对象：{chain.entry_object}",
            "",
            "骨架：",
            chain.chain_skeleton,
            "",
            "步骤：",
        ]
        lines.extend(f"{index}. {step}" for index, step in enumerate(chain.steps, 1))
        lines.append("")
        lines.append("前置条件（需人工核对）：")
        if chain.prerequisites:
            lines.extend(f"- {item}" for item in chain.prerequisites)
        else:
            lines.append("- 未声明；仍取决于应用配置")
        lines.append("限制：" + chain.limitations)
        lines.append("风险说明：" + chain.risk_note)
        lines.append(
            "占位符："
            + ("、".join("{" + name + "}" for name in chain.placeholder_names) or "无")
        )
        return "\n".join(lines)

    def compare_chain_options(self) -> list[tuple[str, str]]:
        chains = self.registry.chains_for(self.engine, engine_filter="current")
        if len(chains) < 2:
            chains = self.registry.ordered_chains()
        options = [
            (f"{item.name} · {CHAIN_CATEGORY_LABELS.get(item.category, item.category)}", item.id)
            for item in chains
        ]
        if not options:
            options = [("没有可比较的对象链", "none")]
        return options

    def compare_warning(self, chain_a_id: str | None, chain_b_id: str | None) -> str:
        chain_a = (
            self.registry.get_chain(chain_a_id)
            if chain_a_id and chain_a_id != "none"
            else None
        )
        chain_b = (
            self.registry.get_chain(chain_b_id)
            if chain_b_id and chain_b_id != "none"
            else None
        )
        if chain_a is None or chain_b is None:
            return "请选择两条对象链；没有可比较链时请切换到有内置链的引擎或追加 chains.yaml。"
        if chain_a.category != chain_b.category:
            return (
                f"⚠ 两条链类别不同（{CHAIN_CATEGORY_LABELS.get(chain_a.category, chain_a.category)} vs "
                f"{CHAIN_CATEGORY_LABELS.get(chain_b.category, chain_b.category)}）；建议选择同类别链进行对照。"
            )
        if chain_a.id == chain_b.id:
            return "提示：当前选择了同一条链；请在右侧下拉框选择另一条同类别链。"
        return "两条链类别相同，可直接对比骨架、版本与限制。两者均只展示骨架，不自动替换占位符。"


__all__ = [
    "CLOSING",
    "CommandResult",
    "CompletionInfo",
    "HELP_COMMANDS",
    "HELP_KEYS",
    "SstiController",
    "TRIGGERS",
    "ViewItem",
    "placeholderize_filter_syntax",
    "safe_dom_id",
    "short",
]
