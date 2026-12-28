"""Presentation-neutral workbench state and view-model helpers.

This module keeps all interaction logic that used to live in the old TUI
(selection state, chain editing, template filtering, completion lookup,
preview/status formatting and export-content assembly) free of any GUI
toolkit so it can be unit-tested headlessly.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .constants import CONTEXT_IDS
from .model import FilterAssumption, Strategy, UploadPayload, UploadTemplate
from .pipeline import PipelineResult
from .recommender import RecommendationResult, conflict_warnings
from .registry import Registry, SearchResult
from .utils import escape_bytes, parse_escaped_bytes
from .workbench import RefreshInputs, RefreshOutputs, compute_refresh, snapshot_payload

PLACEHOLDER_RE = re.compile(r"\{[A-Z][A-Z0-9_]*\}|__[A-Z][A-Z0-9_]*__")
SEARCH_KIND_LABELS = {
    "transform": "技术",
    "template": "模板",
    "assumption": "假设",
    "strategy": "策略",
    "parser": "差异",
}


# ------------------------------------------------------------------ text helpers
def widget_id(prefix: str, raw: str) -> str:
    """Deterministic widget-safe id component."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", raw)
    return f"{prefix}-{cleaned}"


def location_to_offset(text: str, location: tuple[int, int]) -> int:
    row, column = location
    lines = text.split("\n")
    row = max(0, min(row, len(lines) - 1))
    column = max(0, min(column, len(lines[row])))
    return sum(len(line) + 1 for line in lines[:row]) + column


def offset_to_location(text: str, offset: int) -> tuple[int, int]:
    offset = max(0, min(offset, len(text)))
    row = text.count("\n", 0, offset)
    last_newline = text.rfind("\n", 0, offset)
    column = offset if last_newline == -1 else offset - last_newline - 1
    return row, column


def placeholder_spans(text: str) -> list[tuple[int, int]]:
    return [match.span() for match in PLACEHOLDER_RE.finditer(text)]


def jump_placeholder(
    text: str, start_offset: int, end_offset: int, direction: int
) -> tuple[int, int] | None:
    """Return the target placeholder span for Tab / Shift+Tab navigation."""
    spans = placeholder_spans(text)
    if not spans:
        return None
    if direction > 0:
        return next((span for span in spans if span[0] >= end_offset), spans[0])
    return next((span for span in reversed(spans) if span[1] <= start_offset), spans[-1])


def first_placeholder_in(text: str, start: int, end: int) -> tuple[int, int] | None:
    """Find the first placeholder inside a freshly inserted range."""
    for match in PLACEHOLDER_RE.finditer(text):
        if start <= match.start() and match.end() <= end:
            return match.span()
    return None


def token_at(text: str, cursor: int) -> tuple[int, int, str] | None:
    """Return the whitespace-delimited token ending at ``cursor``."""
    start = cursor
    lower_bound = max(0, cursor - 48)
    while start > lower_bound and not text[start - 1].isspace():
        start -= 1
    token = text[start:cursor]
    if not token or len(token) > 48:
        return None
    return start, cursor, token


def template_label_text(template: UploadTemplate) -> str:
    preview = ""
    for line in template.template.splitlines():
        cleaned = line.strip()
        if cleaned:
            preview = cleaned[:74]
            break
    if preview:
        return f"{template.name}  ·  {preview}"
    return template.name


def render_notes_text(notes, parser_label: str, assumption_banner: str = "") -> str:
    lines: list[str] = []
    lines.append(f"解析器差异速查 · 当前假设：{parser_label}")
    if assumption_banner:
        lines.append(assumption_banner)
    lines.append(
        "仅知识索引：不指纹识别、不发送请求；命中任何一项都不能单独证明目标可被利用。"
    )
    for note in notes:
        lines.append("")
        lines.append("▸ " + note.title)
        lines.append(f"  [{', '.join(note.parser_scope)}]")
        lines.append(note.summary)
        lines.append("机制：" + note.mechanism)
        lines.append("人工核对：" + note.verification)
        lines.append("限制：" + note.limitation)
        if note.skeleton:
            lines.append("骨架：")
            lines.append(note.skeleton)
    return "\n".join(lines)


@dataclass
class StatusSnapshot:
    primary: str
    warnings: list[str]
    feedback: str
    secondary: str
    assumption_warning: str


@dataclass
class TemplateView:
    visible: list[UploadTemplate] = field(default_factory=list)
    summary: str = ""
    hits: int = 0


@dataclass
class RecommendationView:
    summary: str = ""
    warning: str = ""
    visible_ids: list[str] = field(default_factory=list)
    visible_items: list = field(default_factory=list)
    detail_default: str = "高亮条目查看完整推荐原因/限制；单击即追加到技术链。"


@dataclass
class CompletionView:
    start: int
    end: int
    query: str
    items: list


class WorkbenchController:
    """State + pure view-model logic for the upload workbench."""

    def __init__(
        self,
        registry: Registry,
        *,
        initial_parser: str = "php",
        initial_language: str = "php",
        initial_context: str = "multipart",
    ) -> None:
        self.registry = registry
        self.target_parser = initial_parser if initial_parser in registry.parser_profiles else "php"
        if registry.webshell.get_language(initial_language).id == initial_language:
            self.target_language = initial_language
        else:
            self.target_language = "php"
        self.target_context = initial_context if initial_context in CONTEXT_IDS else "multipart"
        self.selected_transform_ids: list[str] = []
        self.assumption_ids: list[str] = []
        self.content_link_source: str | None = None
        self.feedback = ""
        self.last_export_path: str | None = None
        self.pipeline_result: PipelineResult | None = None
        self.recommend_result: RecommendationResult | None = None
        self.preview_text = ""
        self.refresh_errors: list[str] = []
        self.webshell_result = None
        self.htaccess_result = None

    # ------------------------------------------------------------ selections
    def valid_selected_transform_ids(self) -> list[str]:
        return [item for item in self.selected_transform_ids if item in self.registry.transforms]

    def set_parser(self, value: str) -> bool:
        if value not in self.registry.parser_profiles or value == self.target_parser:
            return False
        self.target_parser = value
        return True

    def set_language(self, value: str) -> bool:
        resolved = self.registry.webshell.get_language(value).id
        if resolved != value or resolved == self.target_language:
            return False
        self.target_language = resolved
        return True

    def set_context(self, value: str) -> bool:
        if value not in CONTEXT_IDS or value == self.target_context:
            return False
        self.target_context = value
        return True

    def set_transform_selected(self, transform_id: str, selected: bool) -> bool:
        if transform_id not in self.registry.transforms:
            return False
        if selected:
            if transform_id not in self.selected_transform_ids:
                self.selected_transform_ids.append(transform_id)
        else:
            if transform_id in self.selected_transform_ids:
                self.selected_transform_ids.remove(transform_id)
        return True

    def sync_category_selection(self, category: str, new_values: list[str], old_values: list[str]) -> None:
        """Apply a category list change while preserving global chain order."""
        for transform_id in list(self.selected_transform_ids):
            if transform_id in old_values and transform_id not in new_values:
                self.selected_transform_ids.remove(transform_id)
        for transform_id in new_values:
            if transform_id not in self.selected_transform_ids:
                self.selected_transform_ids.append(transform_id)

    def remove_chain_step(self, index: int) -> str:
        if not (0 <= index < len(self.selected_transform_ids)):
            return ""
        transform_id = self.selected_transform_ids[index]
        transform = self.registry.get_transform(transform_id)
        self.set_transform_selected(transform_id, False)
        return f"已移除技术：{transform.name if transform else transform_id}；后续已重算"

    def apply_strategy(self, strategy_id: str) -> str:
        strategy: Strategy | None = self.registry.get_strategy(strategy_id)
        if strategy is None:
            return ""
        new_ids: list[str] = []
        missing: list[str] = []
        for transform_id in strategy.chain:
            if transform_id not in self.registry.transforms:
                missing.append(transform_id)
                continue
            if transform_id not in new_ids:
                new_ids.append(transform_id)
        self.selected_transform_ids = new_ids
        message = f"已应用策略：{strategy.name}（{len(new_ids)} 步）"
        if missing:
            message += "；缺失技术 " + ", ".join(missing)
        return message

    def apply_recommendation(self, transform_id: str) -> str:
        transform = self.registry.get_transform(transform_id)
        if transform is None:
            return ""
        self.set_transform_selected(transform_id, True)
        return f"已追加推荐技术：{transform.name}"

    def set_assumption_selected(self, assumption_id: str, selected: bool) -> bool:
        if assumption_id not in self.registry.assumptions:
            return False
        if selected:
            if assumption_id not in self.assumption_ids:
                self.assumption_ids.append(assumption_id)
        else:
            if assumption_id in self.assumption_ids:
                self.assumption_ids.remove(assumption_id)
        return True

    def set_assumption_ids(self, new_values: list[str]) -> None:
        valid = [item for item in new_values if item in self.registry.assumptions]
        if valid != self.assumption_ids:
            self.assumption_ids = valid

    # ------------------------------------------------------------- payloads
    def build_base_payload(
        self,
        *,
        filename: str,
        content_type: str,
        magic_text: str,
        content: str,
    ) -> UploadPayload:
        return UploadPayload(
            filename=filename,
            content_template=content,
            content_type=content_type,
            magic_prefix=parse_escaped_bytes(magic_text),
            target_context=self.target_context,
            target_parser=self.target_parser,
            notes="",
        )

    def make_refresh_inputs(self, payload: UploadPayload) -> RefreshInputs:
        return RefreshInputs(
            base=snapshot_payload(payload),
            transform_ids=tuple(self.valid_selected_transform_ids()),
            assumption_ids=tuple(self.assumption_ids),
            parser=self.target_parser,
        )

    def compute_refresh(self, inputs: RefreshInputs) -> RefreshOutputs:
        return compute_refresh(self.registry, inputs)

    def apply_refresh_outputs(self, outputs: RefreshOutputs) -> None:
        self.refresh_errors = list(outputs.errors)
        if outputs.pipeline is not None:
            self.pipeline_result = outputs.pipeline
            self.preview_text = self.format_variant_preview(outputs.pipeline)
        else:
            self.pipeline_result = None
            self.preview_text = "预览不可用：\n" + "\n".join(outputs.errors)
        self.recommend_result = outputs.recommendation
        if outputs.errors and not self.feedback:
            self.feedback = "；".join(outputs.errors)

    def format_variant_preview(self, pipeline: PipelineResult) -> str:
        variant = pipeline.variant
        final = pipeline.final
        profile = self.registry.profile_for(self.target_parser)
        lines = [
            f"目标解析器: {profile.label}",
            f"目标上下文: {self.target_context}",
            "",
            f"文件名: {variant.filename}",
            f"Content-Type: {variant.content_type or '(省略)'}",
            "魔术字节: " + (escape_bytes(variant.magic_prefix) if variant.magic_prefix else "(无)"),
            "",
            "内容骨架:",
            variant.content_template,
        ]
        if final.staged_files:
            lines.extend(["", "配置 / 附加阶段骨架（仍为占位符文本）:"])
            for index, staged in enumerate(final.staged_files, start=1):
                lines.append(f"[{index}] {staged.filename} · {staged.content_type}")
                lines.append(staged.content)
        lines.extend(
            [
                "",
                "HTTP 请求骨架（仅字符串，不发送）:",
                variant.request_skeleton,
                "",
                "风险与限制:",
                variant.risk_note,
                "",
                "说明:",
            ]
        )
        if variant.explanation:
            lines.extend(variant.explanation)
        else:
            lines.append("未应用绕过技术；仅显示基础输入与请求骨架。")
        return "\n".join(lines)

    # ------------------------------------------------------------- templates
    def template_view(self, category: str = "all", query: str = "") -> TemplateView:
        visible = self.registry.visible_templates(
            self.target_parser,
            self.target_context,
            self.target_language,
            self.assumption_ids,
            category,
            query,
        )
        selected = set(self.assumption_ids)
        hits = len([t for t in visible if selected & set(t.assumption_scope)])
        total = len(self.registry.templates)
        if query.strip():
            summary = f"匹配 {len(visible)} 项 · 共 {total} 个模板"
        else:
            summary = f"当前可用 {len(visible)}/{total} 个模板"
        if selected:
            summary += f" · 命中已选假设 {hits} 项"
        if category not in ("all", ""):
            summary += f" · 类别：{self.registry.template_category_label(category)}"
        return TemplateView(visible=visible, summary=summary, hits=hits)

    def template_detail(self, template: UploadTemplate) -> str:
        return (
            f"{template.name} · {self.registry.template_category_label(template.category)}\n"
            f"{template.description}\n风险/限制：{template.risk_note}"
        )

    def template_feedback(self, template: UploadTemplate) -> str:
        feedback = f"已插入模板：{template.name}"
        if template.risk_note:
            feedback += f"；{template.risk_note}"
        return feedback

    # ---------------------------------------------------------- completions
    def completion_view(self, text: str, cursor: int) -> CompletionView | None:
        token = token_at(text, cursor)
        if token is None:
            return None
        start, end, query = token
        items = self.registry.completion_candidates(
            query,
            self.target_parser,
            self.target_context,
            self.target_language,
            self.assumption_ids,
        )
        # After typing ``shell.p``, complete the suffix after the last dot
        # (``.p`` -> ``.php``) instead of treating the whole filename as the
        # trigger.  Text before the dot is preserved.
        if not items and "." in query:
            dot = query.rfind(".")
            suffix = query[dot:]
            if suffix != query:
                suffix_items = self.registry.completion_candidates(
                    suffix,
                    self.target_parser,
                    self.target_context,
                    self.target_language,
                    self.assumption_ids,
                )
                if suffix_items:
                    items = suffix_items
                    start = start + dot
                    query = suffix
        if not items:
            return None
        return CompletionView(start=start, end=end, query=query, items=items)

    def completion_label(self, item) -> str:
        label = item.label
        label += "  ·  模板" if item.template_id else "  ·  候选"
        preview = item.insert.splitlines()[0][:70] if item.insert else ""
        if preview:
            label += "  " + preview
        return label

    # --------------------------------------------------------------- search
    def search_results(self, query: str, limit: int = 60) -> list[SearchResult]:
        return self.registry.search(query, limit=limit)

    def search_result_label(self, result: SearchResult) -> str:
        kind = SEARCH_KIND_LABELS.get(result.kind, result.kind)
        return f"[{kind}] {result.label}  ·  {result.detail}"

    # ----------------------------------------------------------- notes/table
    def parser_notes_text(self) -> str:
        notes = self.registry.notes_for(self.assumption_ids, self.target_parser)
        profile = self.registry.profile_for(self.target_parser)
        selected_names = [
            self.registry.assumptions[item].name
            for item in self.assumption_ids
            if item in self.registry.assumptions
        ]
        banner = "已选假设：" + "、".join(selected_names[:6]) if selected_names else ""
        return render_notes_text(notes, profile.label, banner)

    def tech_table_rows(self) -> list[tuple[str, str, str, str, str, str, str]]:
        rows: list[tuple[str, str, str, str, str, str, str]] = []
        for transform in self.registry.transforms.values():
            assumptions = [
                self.registry.assumptions[item].name
                for item in transform.applicable_when
                if item in self.registry.assumptions
            ]
            rows.append(
                (
                    transform.name,
                    self.registry.category_label(transform.category),
                    transform.example,
                    transform.description,
                    "、".join(assumptions) or "未限定",
                    ", ".join(transform.parser_scope),
                    transform.risk_note,
                )
            )
        return rows

    def tech_table_text(self) -> str:
        header = "技术 · 类别 · 示例 · 原理/说明 · 适用假设 · 解析器范围 · 限制/提示"
        blocks = [header]
        for row in self.tech_table_rows():
            blocks.extend(
                [
                    "",
                    f"【{row[0]}】 {row[1]}",
                    f"示例：{row[2]}",
                    f"说明：{row[3]}",
                    f"适用假设：{row[4]}",
                    f"解析器：{row[5]}",
                    f"限制：{row[6]}",
                ]
            )
        return "\n".join(blocks)

    # ------------------------------------------------------------ strategies
    def strategy_label(self, strategy: Strategy) -> str:
        names: list[str] = []
        for transform_id in strategy.chain:
            transform = self.registry.get_transform(transform_id)
            names.append(transform.name if transform else transform_id)
        return f"{strategy.name}  ·  " + " → ".join(names)

    def strategy_detail(self, strategy: Strategy) -> str:
        return f"{strategy.name}：{strategy.scenario}\n{strategy.description}"

    # --------------------------------------------------------- recommendations
    def recommendation_view(self) -> RecommendationView:
        result = self.recommend_result
        if result is None:
            return RecommendationView(summary="推荐不可用。")
        unapplied = [item for item in result.items if not item.applied and item.relevant]
        applied_count = sum(1 for item in result.items if item.applied)
        parser_label = self.registry.profile_for(self.target_parser).label
        view = RecommendationView(
            summary=f"推荐 {len(unapplied)} 项 · 已应用 {applied_count} 项 · {parser_label}"
        )
        if result.warnings:
            view.warning = "冲突警告：" + "；".join(item.message for item in result.warnings)
        visible = unapplied[:24]
        view.visible_items = visible
        view.visible_ids = [item.transform.id for item in visible]
        return view

    @staticmethod
    def recommendation_button_label(item) -> str:
        if any("推荐" in reason for reason in item.reasons):
            short_reason = "假设推荐"
        elif item.reasons:
            short_reason = "适用假设"
        else:
            short_reason = "通用候选"
        return f"一键应用 · {short_reason} · {item.transform.name}"

    @staticmethod
    def recommendation_detail(item) -> str:
        reasons = "；".join(item.reasons) or "通用候选"
        return (
            f"{item.transform.name}：{reasons}\n{item.transform.description}\n"
            f"限制：{item.transform.risk_note}"
        )

    # ---------------------------------------------------------- status/link
    def status_snapshot(self, *, filename_fallback: str = "") -> StatusSnapshot:
        warnings = conflict_warnings(
            self.registry,
            self.assumption_ids,
            self.valid_selected_transform_ids(),
        )
        warning_messages: list[str] = []
        for warning in warnings:
            if warning.message not in warning_messages:
                warning_messages.append(warning.message)
        for note in self.refresh_errors:
            if note not in warning_messages:
                warning_messages.append(note)
        parser_label = self.registry.profile_for(self.target_parser).label
        language_label = self.registry.webshell.get_language(self.target_language).label
        rec_count = 0
        if self.recommend_result is not None:
            rec_count = sum(
                1
                for item in self.recommend_result.items
                if not item.applied and item.relevant
            )
        webshell_text = (
            "马骨架 已生成/占位符未替换" if self.webshell_result is not None else "马骨架 待生成"
        )
        htaccess_text = ".htaccess 已生成" if self.htaccess_result is not None else ".htaccess 待生成"
        link_labels = {"webshell": "马骨架", "htaccess": ".htaccess"}
        link_text = ""
        if self.content_link_source in link_labels:
            link_text = f" · 内容联动：{link_labels[self.content_link_source]}"
        if self.pipeline_result is not None:
            filename_len = len(self.pipeline_result.final.filename)
        else:
            filename_len = len(filename_fallback)
        primary = (
            f"解析器 {parser_label} · 语言 {language_label} · 上下文 {self.target_context} · "
            f"技术链 {len(self.selected_transform_ids)} 项 · 假设 {len(self.assumption_ids)} 项 · "
            f"推荐 {rec_count} 项 · {webshell_text} · {htaccess_text}{link_text} · "
            f"文件名 {filename_len} 字符 · 预览 {len(self.preview_text)} 字符"
        )
        secondary = (
            ("警告：" + " | ".join(warning_messages))
            if warning_messages
            else "假设冲突：无"
        )
        assumption_warning = "\n".join(warning_messages) if warning_messages else "当前没有假设冲突。"
        return StatusSnapshot(
            primary=primary,
            warnings=warning_messages,
            feedback=self.feedback,
            secondary=secondary,
            assumption_warning=assumption_warning,
        )

    # -------------------------------------------------------------- linking
    def apply_webshell_link_state(self, enabled: bool) -> None:
        if enabled:
            self.content_link_source = "webshell"
            self.feedback = "已开启马骨架→内容模板实时联动（已关闭其他联动源）"
        elif self.content_link_source == "webshell":
            self.content_link_source = None
            self.feedback = "已关闭马骨架实时联动；当前内容模板保持不变"
        else:
            self.feedback = "已关闭马骨架实时联动；当前内容模板保持不变"

    def apply_htaccess_link_state(self, enabled: bool) -> None:
        if enabled:
            self.content_link_source = "htaccess"
            self.feedback = "已开启 .htaccess→内容模板实时联动（已关闭其他联动源）"
        elif self.content_link_source == "htaccess":
            self.content_link_source = None
            self.feedback = "已关闭 .htaccess 实时联动；当前内容模板保持不变"
        else:
            self.feedback = "已关闭 .htaccess 实时联动；当前内容模板保持不变"

    # --------------------------------------------------------------- export
    def export_contents(self) -> dict[str, str]:
        """Return the currently available text exports, keyed by format id."""
        contents: dict[str, str] = {}
        if self.preview_text:
            contents["preview"] = self.preview_text
        pipeline = self.pipeline_result
        if pipeline is not None:
            final = pipeline.final
            variant = pipeline.variant
            if final.content_template:
                contents["content"] = final.content_template
            payload_text = (
                (escape_bytes(final.magic_prefix) if final.magic_prefix else "")
                + final.content_template
            )
            if payload_text:
                contents["payload"] = payload_text
            if variant.request_skeleton:
                contents["request"] = variant.request_skeleton
            if final.staged_files:
                staged_blocks = [
                    f"# file: {staged.filename}\n{staged.content}"
                    for staged in final.staged_files
                ]
                contents["config"] = "\n\n".join(staged_blocks)
        if self.webshell_result is not None and self.webshell_result.skeleton:
            contents["webshell"] = self.webshell_result.skeleton
        if self.htaccess_result is not None and self.htaccess_result.content:
            contents["htaccess"] = self.htaccess_result.content
        return contents
