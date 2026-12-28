"""UI-independent workbench controller for the ssrf-tui GUI.

All state, pipeline execution, parameter wrapping, strategy/template
application, assumption recommendations and quick-reference lookup live here so
the CustomTkinter layer stays a thin view and the behaviour can be tested
without creating a Tk root.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Callable

from .param_builder import ParamVariant, build_param_variants, render_param_preview
from .pipeline import PipelineResult, TransformPipeline
from .recommender import RecommendationResult, recommend

if TYPE_CHECKING:  # pragma: no cover
    from .catalog import Template
    from .registry import Registry
    from .transforms.base import Transform

DEFAULT_BASE = "http://127.0.0.1:8080/admin"
MAX_RECOMMENDATION_CARDS = 20
PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}")
MODES = ("url", "param")


def placeholder_spans(text: str) -> list[tuple[int, int]]:
    """Return character spans of ``{UPPERCASE}`` placeholders in ``text``."""

    return [match.span() for match in PLACEHOLDER_RE.finditer(text)]


def next_placeholder_span(
    spans: list[tuple[int, int]],
    selection_start: int,
    selection_end: int,
    direction: int,
) -> tuple[int, int] | None:
    """Pick the next placeholder span relative to the current selection.

    ``direction`` is ``1`` for Tab (next) or ``-1`` for Shift+Tab (previous).
    Returns ``None`` when there are no placeholders.
    """

    if not spans:
        return None
    start, end = (selection_start, selection_end)
    if start > end:
        start, end = end, start

    current: int | None = None
    for index, (span_start, span_end) in enumerate(spans):
        if (span_start, span_end) == (start, end) or span_start <= start < span_end:
            current = index
            break
    if current is not None:
        target = (current + direction) % len(spans)
    elif direction > 0:
        target = next(
            (index for index, (span_start, _) in enumerate(spans) if span_start >= end),
            0,
        )
    else:
        target = next(
            (
                index
                for index in range(len(spans) - 1, -1, -1)
                if spans[index][1] <= start
            ),
            len(spans) - 1,
        )
    return spans[target]


class WorkbenchController:
    """Holds all workbench state and pure domain operations."""

    def __init__(self, registry: "Registry | None" = None) -> None:
        from .registry import Registry

        self.registry: Registry = registry or Registry()
        self.chain: list[str] = []
        self._pipeline = TransformPipeline([])
        self._pipeline_result = PipelineResult(target="", output="", steps=())
        self.preview_text: str = ""
        self.copy_value: str = ""
        self.param_variants: list[ParamVariant] = []
        self.mode: str = "url"
        self.protocol: str = "any"
        self.param_name: str = "url"
        self.base_text: str = DEFAULT_BASE
        self.assumptions: set[str] = set()
        self._recommendation_result = RecommendationResult(
            items=(), conflicts=(), rationale="", selected_assumptions=()
        )
        self._quickref_selected_id: str | None = None
        self._quickref_query: str = ""
        self.feedback: str = ""

        self.recompute()
        self.compute_recommendation()

    # ----------------------------------------------------------------- lookup
    def current_target(self) -> str:
        return self.base_text.strip()

    def current_param_name(self) -> str:
        return self.param_name.strip() or "url"

    def selected_transforms(self) -> list["Transform"]:
        transforms: list["Transform"] = []
        for transform_id in self.chain:
            transform = self.registry.get(transform_id)
            if transform is not None:
                transforms.append(transform)
        return transforms

    @property
    def pipeline_result(self) -> PipelineResult:
        return self._pipeline_result

    @property
    def recommendation_result(self) -> RecommendationResult:
        return self._recommendation_result

    # --------------------------------------------------------------- pipeline
    def recompute(self) -> None:
        target = self.current_target()
        pipeline = TransformPipeline(self.selected_transforms())
        self._pipeline = pipeline
        self._pipeline_result = pipeline.run(target)
        self._finalize_variant()

    def _finalize_variant(self) -> None:
        """Rebuild preview/copy values from the current pipeline result."""

        target = self.current_target()
        result = self._pipeline_result
        if self.mode == "param":
            if not target:
                self.param_variants = []
                self.copy_value = ""
                self.preview_text = "（参数模式：请输入目标 URL，或从左侧模板面板插入骨架）"
                return
            param_name = self.current_param_name()
            variants = build_param_variants(param_name, result.output)
            self.param_variants = variants
            chain_summary = result.steps_summary() if self.chain else None
            self.preview_text = render_param_preview(
                variants,
                param_name=param_name,
                target=result.output,
                chain_summary=chain_summary,
            )
            self.copy_value = variants[0].value if variants else ""
            return

        self.param_variants = []
        if target:
            self.preview_text = result.output
            self.copy_value = result.output
        else:
            self.preview_text = "（等待输入基础 URL，或从左侧模板面板插入骨架）"
            self.copy_value = ""

    def trace_text(self) -> str:
        target = self.current_target() or "（空）"
        return f"输入: {target}\n{self._pipeline_result.trace_text()}"

    # ---------------------------------------------------------------- inputs
    def set_base_text(self, text: str) -> None:
        self.base_text = text
        self.feedback = ""
        self.recompute()
        self.compute_recommendation()

    def set_param_name(self, name: str) -> None:
        if name == self.param_name:
            return
        self.param_name = name
        self.feedback = ""
        self.recompute()

    def set_mode(self, mode: str) -> bool:
        if mode not in MODES:
            return False
        if mode == self.mode:
            return False
        self.mode = mode
        self.feedback = ""
        self.recompute()
        return True

    def set_protocol(self, protocol: str) -> bool:
        if protocol == self.protocol:
            return False
        self.protocol = protocol
        self.feedback = ""
        self.compute_recommendation()
        return True

    # ---------------------------------------------------------------- chain
    def _after_chain_changed(self, *, recompute: bool = True) -> None:
        if recompute:
            self.recompute()
        else:
            self._finalize_variant()
        self.compute_recommendation()

    def add_transform(self, transform_id: str, *, quiet: bool = False) -> bool:
        transform = self.registry.get(transform_id)
        if transform is None:
            return False
        if transform_id in self.chain:
            if not quiet:
                self.feedback = f"技术「{transform.name}」已在技术链中"
            return False
        self.chain.append(transform_id)
        self.feedback = f"已添加技术「{transform.name}」"
        self._after_chain_changed()
        return True

    def remove_chain_step(self, index: int) -> bool:
        if not 0 <= index < len(self.chain):
            return False
        removed_id = self.chain[index]
        removed = self.registry.get(removed_id)
        removed_name = removed.name if removed is not None else removed_id
        target = self.current_target()
        can_reuse = (
            len(self._pipeline_result.steps) == len(self.chain)
            and self._pipeline_result.target == target
        )
        if can_reuse:
            try:
                _, result = TransformPipeline.remove_and_recompute(
                    self._pipeline, self._pipeline_result, target, index
                )
            except Exception:
                can_reuse = False
            else:
                self.chain.pop(index)
                self._pipeline_result = result
                self.feedback = (
                    f"已移除第 {index + 1} 步「{removed_name}」，后续步骤已基于新输入重算"
                )
                self._after_chain_changed(recompute=False)
                return True
        self.chain.pop(index)
        self.feedback = f"已移除第 {index + 1} 步「{removed_name}」，后续步骤已重算"
        self._after_chain_changed()
        return True

    def remove_transform_by_id(self, transform_id: str) -> bool:
        if transform_id not in self.chain:
            return False
        return self.remove_chain_step(self.chain.index(transform_id))

    def clear_chain(self) -> bool:
        if not self.chain:
            self.feedback = "技术链已经为空"
            return False
        self.chain.clear()
        self.feedback = "已清空技术链"
        self._after_chain_changed()
        return True

    def chain_labels(self) -> list[str]:
        labels: list[str] = []
        for index, transform_id in enumerate(self.chain):
            transform = self.registry.get(transform_id)
            name = transform.name if transform is not None else transform_id
            labels.append(f"{index + 1}. {name}  ✕")
        return labels

    # ------------------------------------------------------------- templates
    def insert_template(self, template_id: str) -> "Template | None":
        template = self.registry.get_template(template_id)
        if template is None:
            return None
        self.base_text = template.template
        self.feedback = f"已插入模板「{template.name}」；Tab / Shift+Tab 切换占位符"
        self.recompute()
        self.compute_recommendation()
        return template

    # ------------------------------------------------------------- strategies
    def apply_strategy(self, strategy_id: str) -> bool:
        strategy = self.registry.get_strategy(strategy_id)
        if strategy is None:
            return False
        chain = [
            transform_id
            for transform_id in strategy.chain
            if self.registry.get(transform_id)
        ]
        if not chain:
            self.feedback = f"策略「{strategy.name}」没有可用的技术步骤"
            return False

        if strategy.param_mode:
            self.mode = "param"
            if strategy.param_name:
                self.param_name = strategy.param_name

        self.chain = chain
        self.feedback = f"已应用策略「{strategy.name}」（{len(chain)} 步）"
        self._after_chain_changed()
        return True

    # ----------------------------------------------------------- assumptions
    def set_assumption(self, assumption_id: str, value: bool) -> bool:
        if assumption_id not in self.registry.assumptions:
            return False
        if value:
            self.assumptions.add(assumption_id)
        else:
            self.assumptions.discard(assumption_id)
        self.feedback = ""
        self.compute_recommendation()
        return True

    def compute_recommendation(self) -> None:
        output = self._pipeline_result.output if self.current_target() else ""
        self._recommendation_result = recommend(
            self.registry,
            self.assumptions,
            self.protocol,
            self.chain,
            output,
        )

    def recommendation_display_items(self):
        """Return recommendation cards to show (capped, custom items retained)."""

        result = self._recommendation_result
        display_items = list(result.items)
        if len(display_items) > MAX_RECOMMENDATION_CARDS:
            displayed_ids = {
                item.transform.id for item in display_items[:MAX_RECOMMENDATION_CARDS]
            }
            extras = [
                item
                for item in display_items[MAX_RECOMMENDATION_CARDS:]
                if item.transform.is_custom and item.transform.id not in displayed_ids
            ]
            display_items = display_items[:MAX_RECOMMENDATION_CARDS] + extras
        return display_items

    def recommendation_summary(self) -> str:
        result = self._recommendation_result
        display_items = self.recommendation_display_items()
        if self.assumptions:
            text = f"未应用推荐 {len(result.items)} 项 · 假设 {len(self.assumptions)} 项"
            if len(display_items) < len(result.items):
                text += f" · 显示前 {MAX_RECOMMENDATION_CARDS} 项"
            return text
        return "未勾选假设：显示通用推荐（最多 12 项）；勾选后自动匹配。"

    def rationale_text(self) -> str:
        selected = [
            assumption
            for assumption in self.registry.assumptions.values()
            if assumption.id in self.assumptions
        ]
        if not selected:
            return "推荐依据：尚未勾选过滤器假设；当前按手动技术链生成。"
        first = selected[:2]
        message = "推荐依据：" + "；".join(
            f"{assumption.name} → {assumption.reason}" for assumption in first
        )
        if len(selected) > 2:
            message += f"；另有 {len(selected) - 2} 项假设见右侧推荐"
        return message

    # ---------------------------------------------------------------- status
    def status_lines(self) -> tuple[str, str]:
        """Return ``(main_line, warning_line)`` for the status bar."""

        selected_assumptions = [
            assumption
            for assumption in self.registry.assumptions.values()
            if assumption.id in self.assumptions
        ]
        assumption_text = "未勾选"
        if selected_assumptions:
            names = [assumption.name for assumption in selected_assumptions]
            if len(names) <= 2:
                assumption_text = f"{len(names)} 项（{'、'.join(names)}）"
            else:
                assumption_text = f"{len(names)} 项（{names[0]}、{names[1]} 等）"

        parts = [
            f"技术 {len(self.chain)} 项",
            f"假设 {assumption_text}",
            f"模式 {'参数' if self.mode == 'param' else 'URL'}",
            f"长度 {len(self.copy_value)}",
        ]
        if self.registry.loaded_custom_ids:
            parts.append(f"自定义 {len(self.registry.loaded_custom_ids)} 项")
        if self.feedback:
            parts.append(self.feedback)
        line = " · ".join(parts)

        warnings: list[str] = []
        if self._pipeline_result.error:
            warnings.append(self._pipeline_result.error)
        seen_assumptions: set[str] = set()
        for conflict in self._recommendation_result.conflicts:
            if conflict.assumption_id in seen_assumptions:
                continue
            seen_assumptions.add(conflict.assumption_id)
            warnings.append(conflict.message)
        for warning in self.registry.warnings:
            if warning not in warnings:
                warnings.append(warning)
        warning_line = ""
        if warnings:
            shown = warnings[:2]
            warning_line = "⚠ " + "；".join(shown)
            if len(warnings) > len(shown):
                warning_line += f"；另有 {len(warnings) - len(shown)} 条提示"
        return line, warning_line

    def status_text(self) -> str:
        line, warning = self.status_lines()
        return f"{line}\n{warning}" if warning else line

    # ------------------------------------------------------------- quick ref
    def search_quickref(self, query: str) -> list["Transform"]:
        self._quickref_query = query
        transforms = self.registry.search_transforms(self._quickref_query)
        if transforms:
            self._quickref_selected_id = transforms[0].id
        else:
            self._quickref_selected_id = None
        return transforms

    def select_quickref(self, transform_id: str | None) -> None:
        self._quickref_selected_id = transform_id

    @property
    def quickref_selected_id(self) -> str | None:
        return self._quickref_selected_id

    @property
    def quickref_query(self) -> str:
        return self._quickref_query

    def quickref_detail_text(self) -> str:
        transform_id = self._quickref_selected_id
        transform = self.registry.get(transform_id) if transform_id else None
        if transform is None:
            return "未找到匹配的技术。可按 id、名称、原理或假设关键词搜索。"
        assumptions = self.registry.assumptions_for_transform(transform)
        assumption_text = (
            "、".join(item.name for item in assumptions)
            or "（未声明适用假设，仍可手动选用）"
        )
        source = "自定义 transforms.yaml" if transform.is_custom else "内置"
        lines = [
            f"{transform.name}",
            f"ID: {transform.id}",
            f"类别: {self.registry.category_label(transform.category)} · 来源: {source}",
            f"适用假设: {assumption_text}",
            f"协议范围: {', '.join(transform.protocol_scope)} · 输出协议: {', '.join(transform.output_protocols)}",
            f"示例: {transform.example}",
            f"原理: {transform.description}",
            f"限制: {transform.risk_note}",
        ]
        if transform.hint_only:
            lines.append("类型: 知识提示/占位文本（非真实请求 URL）")
        if transform.blocked_by:
            blocked_names = [
                self.registry.assumptions[aid].name
                for aid in transform.blocked_by
                if aid in self.registry.assumptions
            ]
            if blocked_names:
                lines.append(f"冲突假设: {'、'.join(blocked_names)}")
        return "\n".join(lines)

    def quickref_apply_state(self) -> tuple[str, bool]:
        """Return ``(button_label, enabled)`` for the quick-ref apply button."""

        selected = (
            self.registry.get(self._quickref_selected_id)
            if self._quickref_selected_id
            else None
        )
        if selected is None:
            return "应用所选技术", False
        if selected.id in self.chain:
            return f"「{selected.name}」已在技术链中", False
        return f"应用「{selected.name}」", True

    def apply_quickref_selection(self) -> bool:
        if not self._quickref_selected_id:
            return False
        return self.add_transform(self._quickref_selected_id)

    # ------------------------------------------------------------------ copy
    def copy_current_variant(self, copy_func: Callable[[str], None]) -> str:
        """Copy the current variant using ``copy_func``.

        Returns ``"ok"``, ``"empty"`` or ``"failed"``.  The caller handles the
        UI fallback when ``"failed"`` is returned.
        """

        if not self.copy_value:
            self.feedback = "没有可复制的变体：请先输入基础 URL 或切换模式"
            return "empty"
        try:
            copy_func(self.copy_value)
        except Exception:
            return "failed"
        self.feedback = f"已复制到剪贴板（{len(self.copy_value)} 字符）"
        return "ok"

    def set_copy_failed_feedback(self) -> None:
        self.feedback = "剪贴板不可用；已聚焦并全选预览，请手动复制"
