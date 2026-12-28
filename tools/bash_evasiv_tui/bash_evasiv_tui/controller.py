"""GUI-independent workbench controller shared by the CustomTkinter front end.

All state transitions, pipeline runs, recommendation ordering, scope handling,
placeholder navigation and status formatting live here so they can be tested
without creating a Tk/CTk window.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .constants import (
    DEFAULT_COMMAND,
    DEFAULT_LENGTH_LIMIT,
    DEFAULT_SHELL,
    RECOMMENDATION_SLOTS,
    SHELLS,
)
from .filters import FILTER_BY_ID, FILTER_IDS
from .pipeline import Pipeline, PipelineResult
from .recommender import Recommendation, RecommendationResult, Recommender
from .registry import Registry
from .scope import DEFAULT_SCOPE, FilterScope, get_scope, scope_options
from .templates import PLACEHOLDER_RE

MAX_STATUS_WARNINGS = 4
COPY_FEEDBACK_SECONDS = 5


# ---------------------------------------------------------------------------
# Pure placeholder helpers (shared with the GUI command editor)
# ---------------------------------------------------------------------------


def placeholder_spans(text: str) -> list[tuple[int, int]]:
    """Return ``(start, end)`` character offsets for every ``{PLACEHOLDER}``."""
    return [(match.start(), match.end()) for match in PLACEHOLDER_RE.finditer(text or "")]


def first_placeholder_span(text: str) -> tuple[int, int] | None:
    spans = placeholder_spans(text)
    return spans[0] if spans else None


def find_placeholder_span(
    text: str,
    selection_start: int,
    selection_end: int,
    *,
    forward: bool = True,
) -> tuple[int, int] | None:
    """Find the next/previous placeholder relative to a cursor or selection.

    ``selection_start`` and ``selection_end`` are character offsets.  When they
    differ the current placeholder is considered "selected" and navigation
    moves past its end (forward) or before its start (backward), matching the
    original workbench behaviour.
    """
    spans = placeholder_spans(text)
    if not spans:
        return None
    start = max(0, min(selection_start, selection_end, len(text)))
    end = min(len(text), max(selection_start, selection_end))
    has_selection = start != end
    if forward:
        for span_start, span_end in spans:
            if has_selection:
                if span_start >= end:
                    return (span_start, span_end)
            elif span_start >= start:
                return (span_start, span_end)
    else:
        for span_start, span_end in reversed(spans):
            if has_selection:
                if span_end <= start:
                    return (span_start, span_end)
            elif span_end <= start:
                if span_start < start or start == 0:
                    return (span_start, span_end)
    return None


# ---------------------------------------------------------------------------
# View models used by the GUI renderer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainStepView:
    index: int
    technique_id: str
    name: str
    label: str
    tooltip: str
    ok: bool = True
    executed: bool = True
    incompatible: bool = False
    error: str | None = None


@dataclass(frozen=True)
class RecommendationCard:
    technique_id: str
    name: str
    lines: tuple[str, ...]
    reasons_text: str
    applied: bool
    shell_ok: bool
    estimated_length: int | None
    tooltip: str


@dataclass(frozen=True)
class ScopeRow:
    filter_id: str
    name: str
    scope: FilterScope
    option_value: str
    label: str


# ---------------------------------------------------------------------------
# Controller
# ---------------------------------------------------------------------------


class WorkbenchController:
    """State and behaviour behind the Bash obfuscation workbench."""

    def __init__(
        self,
        registry: Registry | None = None,
        *,
        user_extensions: bool = True,
        command: str = DEFAULT_COMMAND,
    ) -> None:
        self.registry = (
            registry
            if registry is not None
            else Registry.load(user_extensions=user_extensions)
        )
        self.pipeline = Pipeline()
        self.recommender = Recommender(self.registry)
        self.command: str = command
        self.chain: list[str] = []
        self.active_filters: list[str] = []
        self.filter_scopes: dict[str, FilterScope] = {}
        self.shell: str = DEFAULT_SHELL
        self.length_limit: int = DEFAULT_LENGTH_LIMIT
        self.current_result: PipelineResult | None = None
        self.current_recommendation: RecommendationResult | None = None
        self.copy_feedback: str = ""
        self.recompute()

    # ------------------------------------------------------------------
    # Pipeline / recomputation
    # ------------------------------------------------------------------
    def recompute(self, result_override: PipelineResult | None = None) -> PipelineResult:
        chain = tuple(self.chain)
        if (
            result_override is not None
            and result_override.source == self.command
            and result_override.chain == chain
        ):
            result = result_override
        else:
            result = self.pipeline.run(self.command, list(chain), self.registry)
        self.current_result = result
        self.current_recommendation = self.recommender.recommend(
            list(self.active_filters),
            self.shell,
            self.command,
            self.length_limit,
            filter_scopes=self.filter_scopes,
        )
        return result

    def set_command(self, command: str, *, recompute: bool = True) -> PipelineResult | None:
        self.command = command
        if recompute:
            return self.recompute()
        return self.current_result

    def set_shell(self, shell: str, *, recompute: bool = True) -> bool:
        if shell not in SHELLS:
            return False
        if shell == self.shell:
            return False
        self.shell = shell
        if recompute:
            self.recompute()
        return True

    def set_length_limit(self, value: int | str, *, recompute: bool = True) -> bool:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped.isdigit():
                return False
            parsed = int(stripped)
        else:
            try:
                parsed = int(value)
            except (TypeError, ValueError):
                return False
        parsed = max(1, min(9999, parsed))
        if parsed == self.length_limit:
            return False
        self.length_limit = parsed
        if recompute:
            self.recompute()
        return True

    # ------------------------------------------------------------------
    # Technique chain management
    # ------------------------------------------------------------------
    def selected_techniques(self) -> set[str]:
        return set(self.chain)

    def replace_chain(self, chain: list[str], *, recompute: bool = False) -> None:
        self.chain = [tid for tid in chain if self.registry.get(tid) is not None]
        if recompute:
            self.recompute()

    def set_selected_techniques(
        self, selected: set[str], *, recompute: bool = True
    ) -> bool:
        """Apply a checkbox selection while preserving chain order.

        Existing selected chain steps keep their relative order.  Newly checked
        techniques are appended in registry order, mirroring the workbench's
        SelectionList behaviour.
        """
        selected_valid = {
            tid for tid in selected if self.registry.get(tid) is not None
        }
        if selected_valid == set(self.chain):
            return False
        remaining = [tid for tid in self.chain if tid in selected_valid]
        order = [instance.id for instance in self.registry.obfuscators]
        new_chain = remaining + [
            tid for tid in order if tid in selected_valid and tid not in remaining
        ]
        self.chain = new_chain
        if recompute:
            self.recompute()
        return True

    def toggle_technique(
        self, technique_id: str, enabled: bool, *, recompute: bool = True
    ) -> bool:
        if self.registry.get(technique_id) is None:
            return False
        selected = set(self.chain)
        if enabled:
            selected.add(technique_id)
        else:
            selected.discard(technique_id)
        return self.set_selected_techniques(selected, recompute=recompute)

    def add_technique(self, technique_id: str, *, recompute: bool = True) -> bool:
        if self.registry.get(technique_id) is None:
            return False
        if technique_id in self.chain:
            return False
        self.chain.append(technique_id)
        if recompute:
            self.recompute()
        return True

    def remove_chain_step(
        self, index: int, *, recompute: bool = True
    ) -> PipelineResult | None:
        if index < 0 or index >= len(self.chain):
            return None
        result = self.current_result
        if (
            result is not None
            and result.chain == tuple(self.chain)
            and result.source == self.command
        ):
            new_result = self.pipeline.remove_step(result, index, self.registry)
            self.chain = list(new_result.chain)
            if recompute:
                return self.recompute(result_override=new_result)
            self.current_result = new_result
            return new_result
        new_chain = list(self.chain)
        del new_chain[index]
        self.chain = new_chain
        if recompute:
            return self.recompute()
        return self.current_result

    def apply_strategy_by_id(
        self, strategy_id: str, *, recompute: bool = True
    ) -> PipelineResult | None:
        preset = self.registry.strategy_by_id.get(strategy_id)
        if preset is None:
            return None
        self.replace_chain(list(preset.steps))
        if recompute:
            return self.recompute()
        return self.current_result

    def apply_recommendation(
        self, technique_id: str, *, recompute: bool = True
    ) -> bool:
        return self.add_technique(technique_id, recompute=recompute)

    # ------------------------------------------------------------------
    # Templates
    # ------------------------------------------------------------------
    def template_command(self, template_id: str) -> str | None:
        template = self.registry.template_by_id.get(template_id)
        return template.command if template is not None else None

    def apply_template_command(
        self, template_id: str, *, recompute: bool = True
    ) -> str | None:
        command = self.template_command(template_id)
        if command is None:
            return None
        self.command = command
        if recompute:
            self.recompute()
        return command

    # ------------------------------------------------------------------
    # Filters / scopes
    # ------------------------------------------------------------------
    def set_active_filters(
        self, filter_ids: list[str] | tuple[str, ...] | set[str], *, recompute: bool = True
    ) -> list[str]:
        selected = set(filter_ids)
        self.active_filters = [fid for fid in FILTER_IDS if fid in selected]
        if recompute:
            self.recompute()
        return list(self.active_filters)

    def toggle_filter(
        self, filter_id: str, enabled: bool, *, recompute: bool = True
    ) -> list[str]:
        selected = set(self.active_filters)
        if enabled:
            selected.add(filter_id)
        else:
            selected.discard(filter_id)
        return self.set_active_filters(selected, recompute=recompute)

    def set_filter_scope(
        self, filter_id: str, value: str | FilterScope, *, recompute: bool = True
    ) -> bool:
        if filter_id not in FILTER_BY_ID:
            return False
        try:
            scope = value if isinstance(value, FilterScope) else FilterScope.parse(str(value))
        except ValueError:
            return False
        if self.filter_scopes.get(filter_id, DEFAULT_SCOPE) == scope:
            return False
        self.filter_scopes[filter_id] = scope
        if recompute:
            self.recompute()
        return True

    def apply_scope_option(
        self, filter_id: str, option_value: str, *, recompute: bool = True
    ) -> bool:
        return self.set_filter_scope(filter_id, option_value, recompute=recompute)

    def scope_rows(self) -> list[ScopeRow]:
        rows: list[ScopeRow] = []
        for filter_id in self.active_filters:
            hypothesis = FILTER_BY_ID.get(filter_id)
            if hypothesis is None:
                continue
            scope = get_scope(filter_id, self.filter_scopes)
            rows.append(
                ScopeRow(
                    filter_id=filter_id,
                    name=hypothesis.name,
                    scope=scope,
                    option_value=scope.option_value,
                    label=scope.label,
                )
            )
        return rows

    @staticmethod
    def scope_option_pairs() -> list[tuple[str, str]]:
        return list(scope_options())

    # ------------------------------------------------------------------
    # View helpers
    # ------------------------------------------------------------------
    @property
    def preview_text(self) -> str:
        result = self.current_result
        return result.final if result is not None else ""

    def trace_text(self) -> str:
        result = self.current_result
        if result is None:
            return ""
        return self.format_trace(result)

    def format_trace(self, result: PipelineResult | None = None) -> str:
        if result is None:
            result = self.current_result
        if result is None:
            return ""
        names: list[str] = []
        for technique_id in result.chain:
            instance = self.registry.get(technique_id)
            names.append(instance.name if instance is not None else technique_id)
        lines: list[str] = []
        lines.append("技术链: " + (" → ".join(names) if names else "（空）"))
        lines.append("原始命令:")
        lines.append(result.source)
        lines.append("")
        if not result.steps:
            lines.append("尚未应用技术；以上为原始命令。")
            return "\n".join(lines)
        for index, step in enumerate(result.steps):
            lines.append(f"[{index + 1}] {step.name}  ({step.technique_id})")
            lines.append("  输入:")
            lines.append("    " + step.before.replace("\n", "\n    "))
            if step.error:
                lines.append("  ⚠ 失败: " + step.error)
                lines.append("  后续步骤未执行。")
                lines.append("")
                break
            lines.append("  输出:")
            lines.append("    " + step.after.replace("\n", "\n    "))
            lines.append("")
        if result.error:
            lines.append("最终预览（停在失败前）:")
        else:
            lines.append("最终结果:")
        lines.append(result.final)
        return "\n".join(lines)

    def chain_views(self, result: PipelineResult | None = None) -> list[ChainStepView]:
        if result is None:
            result = self.current_result
        if result is None:
            result = PipelineResult(self.command, tuple(self.chain), (), self.command)
        views: list[ChainStepView] = []
        for index, technique_id in enumerate(result.chain):
            instance = self.registry.get(technique_id)
            name = instance.name if instance is not None else technique_id
            description = instance.description if instance is not None else ""
            step = result.steps[index] if index < len(result.steps) else None
            if step is None:
                label = f"{index + 1}. {name} (未执行) ×"
                tooltip = "前序步骤失败，此步骤尚未执行。"
                views.append(
                    ChainStepView(
                        index=index,
                        technique_id=technique_id,
                        name=name,
                        label=label,
                        tooltip=tooltip,
                        ok=False,
                        executed=False,
                    )
                )
                continue
            if not step.ok:
                label = f"{index + 1}. ⚠ {name} ×"
                tooltip = f"{description}\n失败：{step.error}".strip()
                views.append(
                    ChainStepView(
                        index=index,
                        technique_id=technique_id,
                        name=name,
                        label=label,
                        tooltip=tooltip,
                        ok=False,
                        executed=True,
                        error=step.error,
                    )
                )
                continue
            incompatible = bool(
                instance is not None and self.shell not in instance.shell_compatibility
            )
            if incompatible:
                label = f"{index + 1}. ⚠ {name} ×"
                shells = ", ".join(instance.shell_compatibility) if instance else ""
                tooltip = f"{description}\n不兼容 {self.shell}（支持 {shells}）"
            else:
                label = f"{index + 1}. {name} ×"
                tooltip = f"{description}\n点击移除并重算后续"
            views.append(
                ChainStepView(
                    index=index,
                    technique_id=technique_id,
                    name=name,
                    label=label,
                    tooltip=tooltip,
                    ok=True,
                    executed=True,
                    incompatible=incompatible,
                )
            )
        return views

    def recommendation_summary(self) -> str:
        recommendation = self.current_recommendation
        if recommendation is None or not recommendation.active_filters:
            return "推荐 · 尚未选择过滤器假设"
        return f"{len(recommendation.active_filters)} 假设 · {len(recommendation.items)} 项"

    def recommendation_card(self, item: Recommendation) -> RecommendationCard:
        instance = self.registry.get(item.technique_id)
        applied = item.technique_id in self.chain
        reason_names = "、".join(
            f"{FILTER_BY_ID[fid].name}（{get_scope(fid, self.filter_scopes).label}）"
            for fid in item.reasons
            if fid in FILTER_BY_ID
        )
        name = item.name or item.technique_id
        lines = [name, item.technique_id, f"适用：{reason_names}"]
        if not item.shell_ok:
            shells = "/".join(instance.shell_compatibility if instance else [])
            lines.append(f"⚠ 仅支持 {shells}")
        active = (
            self.current_recommendation.active_filters
            if self.current_recommendation is not None
            else ()
        )
        if item.estimated_length is not None and "length_limit" in active:
            lines.append(f"当前输入预计输出 {item.estimated_length} 字符")
        tooltip = ""
        if instance is not None:
            tooltip = (
                f"{instance.description}\n示例: {self.registry.get_example(instance)}"
            )
        return RecommendationCard(
            technique_id=item.technique_id,
            name=name,
            lines=tuple(lines),
            reasons_text=reason_names,
            applied=applied,
            shell_ok=item.shell_ok,
            estimated_length=item.estimated_length,
            tooltip=tooltip,
        )

    def visible_recommendation_slots(self) -> list[Recommendation]:
        recommendation = self.current_recommendation
        if recommendation is None or not recommendation.active_filters:
            return []
        return list(recommendation.items[:RECOMMENDATION_SLOTS])

    def recommendation_more_text(self) -> str:
        recommendation = self.current_recommendation
        if recommendation is None or not recommendation.active_filters:
            return ""
        remaining = len(recommendation.items) - RECOMMENDATION_SLOTS
        if remaining <= 0:
            return ""
        return f"另有 {remaining} 项候选，可用技术速查面板搜索全部技术。"

    def quick_reference_text(self, query: str = "") -> str:
        return self.registry.quick_reference_text(query)

    # ------------------------------------------------------------------
    # Copy feedback
    # ------------------------------------------------------------------
    def note_copy_success(self, text: str) -> None:
        self.copy_feedback = f"已复制 {len(text)} 字符到剪贴板"

    def note_copy_empty(self) -> None:
        self.copy_feedback = "没有可复制的内容。"

    def note_copy_failure(self, error: object) -> None:
        self.copy_feedback = f"复制失败：{error}。请手动选择下方预览文本。"

    def clear_copy_feedback(self) -> None:
        self.copy_feedback = ""

    # ------------------------------------------------------------------
    # Status bar
    # ------------------------------------------------------------------
    def status_lines(self) -> list[str]:
        result = self.current_result
        if result is None:
            return ["初始化中…"]
        filter_names = [
            FILTER_BY_ID[fid].name
            for fid in self.active_filters
            if fid in FILTER_BY_ID
        ]
        line1 = (
            f"已应用 {len(self.chain)} 项  ·  "
            f"过滤器假设 {len(self.active_filters)} 个"
        )
        if filter_names:
            line1 += f"（{'、'.join(filter_names)}）"
        line1 += (
            f"  ·  Shell {self.shell}"
            f"  ·  预览 {len(result.final)} 字符"
        )
        if self.copy_feedback:
            line1 += f"  ·  {self.copy_feedback}"
        lines = [line1]

        warnings: list[str] = []
        if result.error:
            warnings.append("✗ " + result.error)
        warnings.extend(self.recommender.shell_warnings(list(result.chain), self.shell))
        warnings.extend(
            self.recommender.analyze_conflicts(
                list(result.chain),
                list(self.active_filters),
                result.final,
                length_limit=self.length_limit,
                filter_scopes=self.filter_scopes,
                source=result.source,
                step_outputs=[step.after for step in result.steps if step.ok],
            )
        )
        warnings.extend(self.registry.load_warnings)
        for warning in warnings[:MAX_STATUS_WARNINGS]:
            lines.append("⚠ " + warning)
        if len(warnings) > MAX_STATUS_WARNINGS:
            lines.append(
                f"… 另有 {len(warnings) - MAX_STATUS_WARNINGS} 条警告，见推荐页/速查面板。"
            )
        if not warnings and not result.error:
            if result.chain:
                lines.append("✓ 未发现已知冲突")
            else:
                lines.append("尚未应用技术，预览即原始命令。Ctrl+R 可立即重算。")
        return lines

    def status_text(self) -> str:
        return "\n".join(self.status_lines())

    def has_status_warning(self) -> bool:
        return any(line.startswith(("⚠", "✗")) for line in self.status_lines())


__all__ = [
    "WorkbenchController",
    "ChainStepView",
    "RecommendationCard",
    "ScopeRow",
    "MAX_STATUS_WARNINGS",
    "COPY_FEEDBACK_SECONDS",
    "placeholder_spans",
    "first_placeholder_span",
    "find_placeholder_span",
]
