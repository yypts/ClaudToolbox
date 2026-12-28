"""Display-independent controller logic for the sqli-tui GUI.

This module intentionally has no Tkinter / CustomTkinter imports.  It owns the
editor buffer, completion state, placeholder navigation, dialect switching,
WAF result calculation, and command handling so the GUI layer stays a thin
widget shell and the behaviour can be tested headlessly.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .completion import CompletionCandidate, CompletionEngine
from .constants import CATEGORY_LABELS, CATEGORY_ORDER, resolve_dialect_name
from .dialects.adapter import (
    CompatibilityIssue,
    Replacement,
    analyze,
    apply_replacements,
    issue_summary,
)
from .dialects.registry import get_dialect
from .function_presets import FunctionPreset
from .metadata_presets import (
    METADATA_CATEGORY_LABELS,
    METADATA_CATEGORY_ORDER,
    MetadataQuery,
)
from .placeholders import (
    PLACEHOLDER_RE,
    PlaceholderSession,
    PlaceholderSpan,
    find_placeholders,
)
from .preset_store import PresetStore, load_repository, repository
from .text_utils import clamp_offset, location_to_offset, offset_to_location
from .waf import WafDataError, WafProfile, WafRule, apply_waf, build_custom_rule

HELP_TEXT = (
    "快捷键：Ctrl+D 方言速查 · Ctrl+F 函数搜索 · Ctrl+R 一键适配 · "
    "Ctrl+T 补全开关 · Ctrl+M 服务器元数据查询 · Ctrl+Q 退出 · "
    "Alt+1…9 插入片段 · Ctrl+Shift+C 复制输入 · Ctrl+Shift+R 复制结果 · "
    "Tab 接受补全/切换占位符\n"
    "WAF 绕过：左侧选择预设，SQL 输入与结果框各有“复制”按钮；"
    "“自定义规则”可在本次会话添加字面量/正则替换\n"
    "命令：/db mysql|mssql|postgresql|oracle|sqlite · /completion on|off · "
    "/clear · /adapt · /reference · /metadata · /help"
)


@dataclass(frozen=True)
class EditorUpdate:
    """Result of a programmatic editor mutation."""

    text: str
    cursor_offset: int
    selection: tuple[int, int] | None = None
    feedback: str = ""


@dataclass(frozen=True)
class CommandResult:
    """Result of running a slash command from the top bar."""

    feedback: str = ""
    action: str | None = None  # reference | metadata | help | None
    editor_update: EditorUpdate | None = None
    dialect_changed: bool = False


# -- pure helpers ---------------------------------------------------------
def candidate_badge(kind: str) -> str:
    return {
        "function": "FN",
        "keyword": "KW",
        "snippet": "SQLi",
        "conversion": "FIX",
    }.get(kind, "SQL")


def format_candidate(candidate: CompletionCandidate, max_length: int = 110) -> str:
    text = f"[{candidate_badge(candidate.kind)}] {candidate.label}"
    if candidate.detail:
        text += f"  —  {candidate.detail}"
    if len(text) > max_length:
        text = text[: max_length - 1] + "…"
    return text


def filter_functions(
    presets: Iterable[FunctionPreset], query: str
) -> list[FunctionPreset]:
    needle = query.strip()
    return [
        preset
        for preset in presets
        if not needle or preset.is_search_match(needle)
    ]


def group_functions_by_category(
    presets: Iterable[FunctionPreset],
) -> list[tuple[str, list[FunctionPreset]]]:
    buckets: dict[str, list[FunctionPreset]] = {}
    for preset in presets:
        buckets.setdefault(preset.category, []).append(preset)
    order = {name: index for index, name in enumerate(CATEGORY_ORDER)}
    categories = sorted(
        buckets,
        key=lambda category: (
            order.get(category, len(order)),
            category.casefold(),
        ),
    )
    return [(category, buckets[category]) for category in categories]


def function_category_label(category: str) -> str:
    return CATEGORY_LABELS.get(category, category)


def metadata_category_options(
    queries: Iterable[MetadataQuery],
) -> list[tuple[str, str]]:
    present = {query.category for query in queries}
    ordered = [
        category
        for category in METADATA_CATEGORY_ORDER
        if category in present
    ]
    ordered.extend(sorted(present - set(ordered)))
    return [
        ("全部类别", "all"),
        *[
            (METADATA_CATEGORY_LABELS.get(category, category), category)
            for category in ordered
        ],
    ]


def filter_metadata_queries(
    queries: Iterable[MetadataQuery],
    search: str = "",
    category: str = "all",
) -> list[MetadataQuery]:
    query_text = search.strip()
    return [
        item
        for item in queries
        if (category == "all" or item.category == category)
        and item.is_search_match(query_text)
    ]


def copy_feedback(text: str, label: str) -> tuple[bool, str]:
    if not text:
        return False, f"{label}为空，没有可复制内容"
    return True, f"已复制 {label}（{len(text)} 字符）"


class SqliController:
    """State and behaviour behind the CustomTkinter widgets."""

    def __init__(
        self,
        *,
        initial_dialect: str = "mysql",
        project_dir: Path | str | None = None,
        user_dir: Path | str | None = None,
        builtin_dir: Path | str | None = None,
    ) -> None:
        if project_dir is not None or user_dir is not None or builtin_dir is not None:
            self.repository: PresetStore = load_repository(
                project_dir=project_dir,
                user_dir=user_dir,
                builtin_dir=builtin_dir,
            )
        else:
            self.repository = repository()

        dialect_id = resolve_dialect_name(initial_dialect)
        if dialect_id is None:
            raise ValueError(
                f"unknown database dialect {initial_dialect!r}; "
                "expected mysql, mssql, postgresql, oracle, or sqlite"
            )
        self.dialect = get_dialect(dialect_id)

        self.completion_engine = CompletionEngine(max_results=12)
        self.completion_enabled = True
        self.completion_candidates: list[CompletionCandidate] = []
        self.completion_highlight = 0
        self.completion_visible = False
        self.completion_generation = 0

        self.text = ""
        self.cursor_offset = 0
        self.selection: tuple[int, int] | None = None
        self.issues: list[CompatibilityIssue] = []
        self.feedback_message = "就绪"
        self.placeholder_session: PlaceholderSession | None = None
        self._pending_change_feedback: tuple[str, str] | None = None

        profiles = list(getattr(self.repository, "waf_profiles", []))
        self.waf_profile_name = profiles[0].name if profiles else ""
        self.waf_custom_rules: list[WafRule] = []
        self.waf_result_text = ""
        self.waf_result_title = "WAF 绕过结果"
        self._refresh_analysis()

    # -- initial state ---------------------------------------------------
    def initial_ready_message(self) -> str:
        issues = self.repository.issues
        if issues:
            return f"就绪 · 预设加载有 {len(issues)} 条提示（见右栏）"
        return f"就绪 · 已加载 {len(self.repository.loaded_files)} 个预设文件"

    def set_feedback(self, message: str) -> None:
        self.feedback_message = message

    # -- reference / status formatting -----------------------------------
    def reference_text(self) -> str:
        lines = [f"当前方言 · {self.dialect.display_name}"]
        for label, value in self.dialect.reference_items():
            lines.append(f"• {label}\n  {value}")
        return "\n".join(lines)

    def context_issue_text(self) -> str:
        issues = self.issues
        if not issues:
            return "没有检测到跨方言语法。"
        lines = [f"检测到 {len(issues)} 处跨方言差异"]
        for issue in issues:
            matched = issue.matched.replace("\n", " ")
            if len(matched) > 90:
                matched = matched[:87] + "..."
            lines.append(
                f"• [{issue.source_display} → {self.dialect.display_name}] {matched}"
            )
            lines.append(f"  {issue.message}")
            if issue.replacement is not None:
                lines.append("  可一键改写")
            elif issue.suggestion:
                lines.append(f"  建议：{issue.suggestion}")
        return "\n".join(lines)

    def preset_status_text(self) -> str:
        issues = self.repository.issues
        if not issues:
            return (
                f"预设来源：{len(self.repository.loaded_files)} 个文件，"
                "无加载警告"
            )
        lines = [f"预设加载提示（{len(issues)}）"]
        for issue in issues[:8]:
            lines.append(f"• {issue}")
        if len(issues) > 8:
            lines.append(f"… 另有 {len(issues) - 8} 条")
        return "\n".join(lines)

    def status_message(self) -> str:
        if self.feedback_message:
            message = self.feedback_message
            if self.issues:
                message += f" · {len(self.issues)} 处方言差异"
            return message
        return issue_summary(self.issues)

    # -- dialect data helpers --------------------------------------------
    def functions(self) -> list[FunctionPreset]:
        return self.dialect.functions()

    def filtered_functions(self, query: str) -> list[FunctionPreset]:
        return filter_functions(self.functions(), query)

    def function_title(self, query: str = "") -> str:
        all_functions = self.dialect.functions()
        functions = filter_functions(all_functions, query)
        title = (
            f"函数预设 · {self.dialect.display_name} · {len(all_functions)} 个"
        )
        if query.strip():
            title += f" · 匹配 {len(functions)} 个"
        return title

    def quick_injections(self) -> list[str]:
        fragments: list[str] = []
        for group_fragments in self.dialect.injection_groups().values():
            fragments.extend(group_fragments)
        return fragments

    def metadata_queries(self) -> list[MetadataQuery]:
        return list(self.dialect.metadata_queries())

    # -- editor state ----------------------------------------------------
    def _refresh_analysis(self) -> None:
        self.issues = analyze(self.text, self.dialect)
        self._refresh_waf_result()

    def handle_editor_change(
        self,
        text: str,
        cursor_offset: int,
        selection: tuple[int, int] | None = None,
    ) -> None:
        """Reaction to a user edit in the SQL editor."""

        self._handle_placeholder_text_change(text)
        self.text = text
        self.cursor_offset = clamp_offset(text, cursor_offset)
        if selection is not None and selection[0] != selection[1]:
            start = clamp_offset(text, min(selection))
            end = clamp_offset(text, max(selection))
            self.selection = (start, end)
        else:
            self.selection = None
        feedback = self._consume_change_feedback(text)
        self.feedback_message = feedback if feedback is not None else ""
        self.close_completion()
        self._refresh_analysis()

    def update_cursor_state(
        self,
        cursor_offset: int,
        selection: tuple[int, int] | None = None,
    ) -> None:
        """Refresh the tracked cursor/selection from the widget."""

        self.cursor_offset = clamp_offset(self.text, cursor_offset)
        if selection is not None and selection[0] != selection[1]:
            start = clamp_offset(self.text, min(selection))
            end = clamp_offset(self.text, max(selection))
            self.selection = (start, end)
        else:
            self.selection = None

    def insert_offset(self) -> int:
        if self.selection is not None:
            return self.selection[1]
        return self.cursor_offset

    def _consume_change_feedback(self, text: str) -> str | None:
        pending = self._pending_change_feedback
        self._pending_change_feedback = None
        if pending is not None and pending[0] == text:
            return pending[1]
        return None

    def replace_range(
        self,
        start: int,
        end: int,
        insert: str,
        *,
        feedback: str,
        select_placeholders: bool = False,
        template_name: str | None = None,
    ) -> EditorUpdate:
        old_text = self.text
        start = clamp_offset(old_text, start)
        end = max(start, clamp_offset(old_text, end))
        new_text = old_text[:start] + insert + old_text[end:]
        self.close_completion()
        self.placeholder_session = None
        final_feedback = feedback
        selection: tuple[int, int] | None = None
        cursor = start + len(insert)

        if select_placeholders:
            spans = find_placeholders(new_text, start, start + len(insert))
            if spans:
                span = spans[0]
                self.placeholder_session = PlaceholderSession(
                    region_start=start,
                    region_end=start + len(insert),
                    active_start=span.start,
                    active_end=span.end,
                    last_text_length=len(new_text),
                )
                selection = (span.start, span.end)
                cursor = span.end
                if template_name:
                    final_feedback = (
                        f"已插入 {template_name} 模板；"
                        "光标位于第一个占位符，按 Tab 切换"
                    )

        self._pending_change_feedback = (new_text, final_feedback)
        self.text = new_text
        self.cursor_offset = cursor
        self.selection = selection
        self._refresh_analysis()
        self._set_feedback_and_clear_pending(final_feedback)
        return EditorUpdate(
            text=new_text,
            cursor_offset=cursor,
            selection=selection,
            feedback=final_feedback,
        )

    def _set_feedback_and_clear_pending(self, message: str) -> None:
        self.feedback_message = message

    def insert_text(
        self,
        insert: str,
        *,
        feedback: str,
        select_placeholders: bool = False,
        template_name: str | None = None,
        at_offset: int | None = None,
    ) -> EditorUpdate:
        offset = self.insert_offset() if at_offset is None else at_offset
        return self.replace_range(
            offset,
            offset,
            insert,
            feedback=feedback,
            select_placeholders=select_placeholders,
            template_name=template_name,
        )

    def load_text(
        self,
        new_text: str,
        cursor_offset: int,
        *,
        feedback: str,
        select_placeholders: bool = False,
    ) -> EditorUpdate:
        self.close_completion()
        self.placeholder_session = None
        self._pending_change_feedback = (new_text, feedback)
        selection: tuple[int, int] | None = None
        cursor = clamp_offset(new_text, cursor_offset)
        if select_placeholders:
            spans = find_placeholders(new_text, 0, len(new_text))
            if spans:
                span = spans[0]
                self.placeholder_session = PlaceholderSession(
                    region_start=0,
                    region_end=len(new_text),
                    active_start=span.start,
                    active_end=span.end,
                    last_text_length=len(new_text),
                )
                selection = (span.start, span.end)
                cursor = span.end
        self.text = new_text
        self.cursor_offset = cursor
        self.selection = selection
        self._refresh_analysis()
        self.feedback_message = feedback
        return EditorUpdate(
            text=new_text,
            cursor_offset=cursor,
            selection=selection,
            feedback=feedback,
        )

    # -- placeholder navigation ------------------------------------------
    def _handle_placeholder_text_change(self, text: str) -> None:
        session = self.placeholder_session
        if session is None:
            return
        if len(text) < session.region_start:
            self.placeholder_session = None
            return
        delta = len(text) - session.last_text_length
        if delta:
            session.region_end = max(
                session.region_start,
                min(len(text), session.region_end + delta),
            )
            session.last_text_length = len(text)

    def _activate_placeholder_span(self, span: PlaceholderSpan) -> None:
        session = self.placeholder_session
        if session is None or session.active_start == span.start:
            return
        self.placeholder_session = PlaceholderSession(
            region_start=session.region_start,
            region_end=session.region_end,
            active_start=span.start,
            active_end=span.end,
            last_text_length=len(self.text),
        )

    def advance_placeholder(
        self, cursor_offset: int | None = None
    ) -> PlaceholderSpan | None:
        session = self.placeholder_session
        if session is None:
            return None
        text = self.text
        if cursor_offset is None:
            if self.selection is not None:
                selection_end = self.selection[1]
            else:
                selection_end = self.cursor_offset
        else:
            selection_end = clamp_offset(text, cursor_offset)
        region_end = min(
            len(text),
            max(session.region_end, selection_end, session.active_end),
        )
        matches = find_placeholders(text, selection_end, region_end)
        if not matches:
            matches = [
                span
                for span in find_placeholders(
                    text, session.active_start, region_end
                )
                if span.start >= selection_end
            ]
        if not matches:
            self.placeholder_session = None
            return None
        span = matches[0]
        self.placeholder_session = PlaceholderSession(
            region_start=session.region_start,
            region_end=region_end,
            active_start=span.start,
            active_end=span.end,
            last_text_length=len(text),
        )
        self.selection = (span.start, span.end)
        self.cursor_offset = span.end
        return span

    # -- completion ------------------------------------------------------
    def compute_candidates(
        self,
        text: str | None = None,
        cursor_offset: int | None = None,
        *,
        serial: int | None = None,
    ) -> list[CompletionCandidate]:
        if serial is not None and serial != self.completion_generation:
            return []
        if not self.completion_enabled:
            return []
        source = self.text if text is None else text
        cursor = self.cursor_offset if cursor_offset is None else cursor_offset
        cursor = clamp_offset(source, cursor)
        try:
            candidates = self.completion_engine.candidates(
                source, cursor, self.dialect, enabled=True
            )
        except Exception:
            candidates = []
        if serial is not None and serial != self.completion_generation:
            return []
        self.completion_candidates = candidates
        self.completion_highlight = 0
        self.completion_visible = bool(candidates) and self.completion_enabled
        return candidates

    def close_completion(self) -> None:
        self.completion_generation += 1
        self.completion_candidates = []
        self.completion_highlight = 0
        self.completion_visible = False

    def accept_completion(self, index: int | None = None) -> EditorUpdate | None:
        if not self.completion_candidates:
            return None
        if index is None:
            index = self.completion_highlight
        if not (0 <= index < len(self.completion_candidates)):
            index = 0
        candidate = self.completion_candidates[index]
        self.close_completion()
        return self.replace_range(
            candidate.replace_start,
            candidate.replace_end,
            candidate.insert,
            feedback=f"已接受补全：{candidate.label}",
            select_placeholders=candidate.kind in {"function", "conversion"},
            template_name=candidate.label,
        )

    def toggle_completion(self) -> bool:
        self.completion_enabled = not self.completion_enabled
        if not self.completion_enabled:
            self.close_completion()
        self.set_feedback(
            "补全已开启" if self.completion_enabled else "补全已关闭"
        )
        return self.completion_enabled

    # -- insertion actions -----------------------------------------------
    def insert_injection(self, fragment: str) -> EditorUpdate:
        return self.insert_text(
            fragment,
            feedback=f"已插入片段：{fragment}",
            select_placeholders=False,
        )

    def insert_quick(self, index: int) -> EditorUpdate | None:
        quick = self.quick_injections()
        if not (0 <= index < len(quick)):
            self.set_feedback("该快捷键没有对应的片段")
            return None
        return self.insert_injection(quick[index])

    def insert_function_preset(self, preset: FunctionPreset) -> EditorUpdate:
        return self.insert_text(
            preset.template,
            feedback=f"已插入 {preset.name} 模板",
            select_placeholders=True,
            template_name=preset.name,
        )

    def insert_metadata_query(self, item: MetadataQuery) -> EditorUpdate:
        placeholders = item.placeholder_names()
        return self.insert_text(
            item.query,
            feedback=f"已插入元数据查询：{item.title}",
            select_placeholders=bool(placeholders),
            template_name=item.title if placeholders else None,
        )

    # -- dialect switching and adaptation --------------------------------
    def switch_dialect(self, name: str) -> bool:
        target_id = resolve_dialect_name(name)
        if target_id is None:
            self.set_feedback(
                f"未知方言：{name}，可选 mysql / mssql / postgresql / oracle"
            )
            return False
        target = get_dialect(target_id)
        if target.name == self.dialect.name:
            self.set_feedback(f"当前已经是 {target.display_name}")
            return True

        self.dialect = target
        self.close_completion()
        self.placeholder_session = None
        self.selection = None
        self.set_feedback(f"正在切换至 {target.display_name}…")
        self._refresh_analysis()
        self.set_feedback(
            f"已切换至 {target.display_name}；函数面板与补全候选已同步刷新"
        )
        return True

    def adapt_sql(self) -> EditorUpdate | None:
        old_text = self.text
        issues = analyze(old_text, self.dialect)
        self.issues = issues
        replacements = [
            issue.replacement
            for issue in issues
            if issue.replacement is not None
        ]
        if not issues:
            self.set_feedback("没有需要适配的跨方言语法")
            self._refresh_analysis()
            return None
        if not replacements:
            self.set_feedback(
                "检测到跨方言差异，但没有可自动替换的写法；请参考右侧建议"
            )
            self._refresh_analysis()
            return None

        new_text = apply_replacements(old_text, issues)
        if new_text == old_text:
            self.set_feedback("没有发生替换")
            return None

        old_cursor = self.insert_offset()
        mapped_cursor = self._map_offset(old_cursor, replacements)
        has_placeholders = any(
            PLACEHOLDER_RE.search(issue.replacement.text)
            for issue in issues
            if issue.replacement is not None
        )
        feedback = f"已适配 {len(replacements)} 处方言差异"
        if has_placeholders:
            feedback += "；存在待填占位符，按 Tab 依次切换"
        self.close_completion()
        return self.load_text(
            new_text,
            mapped_cursor,
            feedback=feedback,
            select_placeholders=has_placeholders,
        )

    @staticmethod
    def _map_offset(
        old_offset: int, replacements: Iterable[Replacement]
    ) -> int:
        shift = 0
        for replacement in sorted(replacements, key=lambda item: item.start):
            if old_offset <= replacement.start:
                break
            if old_offset <= replacement.end:
                return (
                    replacement.start
                    + shift
                    + len(replacement.text)
                )
            shift += len(replacement.text) - (
                replacement.end - replacement.start
            )
        return old_offset + shift

    # -- WAF bypass ------------------------------------------------------
    @property
    def waf_profile(self) -> WafProfile | None:
        lookup = getattr(self.repository, "waf_profile", None)
        if lookup is not None and self.waf_profile_name:
            profile = lookup(self.waf_profile_name)
            if profile is not None:
                return profile
        profiles = list(getattr(self.repository, "waf_profiles", []))
        return profiles[0] if profiles else None

    def waf_profiles(self) -> list[WafProfile]:
        return list(getattr(self.repository, "waf_profiles", []))

    def _refresh_waf_result(self) -> None:
        profile = self.waf_profile
        source = self.text
        transformed = source
        if profile is None:
            title_text = "WAF 绕过结果 · 未加载预设"
        else:
            custom_count = len(self.waf_custom_rules)
            suffix = f" · 自定义 {custom_count}" if custom_count else ""
            title_text = f"WAF 绕过结果 · {profile.title}{suffix}"
            try:
                transformed = apply_waf(
                    source, profile, self.waf_custom_rules
                )
            except Exception as error:  # invalid custom rule must not crash UI
                transformed = source
                self.feedback_message = f"WAF 替换失败：{error}"
        self.waf_result_text = transformed
        self.waf_result_title = title_text

    def select_waf_profile(self, name: str) -> bool:
        lookup = getattr(self.repository, "waf_profile", None)
        profile = lookup(name) if lookup is not None else None
        if profile is None:
            self.set_feedback(f"未知 WAF 预设：{name}")
            return False
        self.waf_profile_name = profile.name
        self._refresh_waf_result()
        self.set_feedback(f"WAF 预设：{profile.title}")
        return True

    def waf_profile_description(self) -> str:
        profile = self.waf_profile
        return profile.description if profile is not None else "未加载 WAF 预设"

    def waf_custom_button_label(self) -> str:
        count = len(self.waf_custom_rules)
        return f"自定义规则 ({count})…" if count else "自定义规则…"

    def add_waf_custom_rule(
        self,
        pattern: str,
        replacement: str,
        *,
        is_regex: bool = False,
    ) -> bool:
        try:
            rule = build_custom_rule(pattern, replacement, is_regex=is_regex)
        except WafDataError as error:
            message = str(error).replace("<custom WAF rule>: ", "")
            self.set_feedback(f"WAF 规则无效：{message}")
            return False
        self.waf_custom_rules.append(rule)
        self._refresh_waf_result()
        self.set_feedback(f"已添加 WAF 自定义规则：{rule.label()}")
        return True

    def remove_waf_custom_rule(self, index: int) -> bool:
        if not (0 <= index < len(self.waf_custom_rules)):
            self.set_feedback("该自定义 WAF 规则不存在")
            return False
        removed = self.waf_custom_rules.pop(index)
        self._refresh_waf_result()
        self.set_feedback(f"已删除 WAF 自定义规则：{removed.label()}")
        return True

    def waf_rule_labels(self) -> list[str]:
        return [rule.label() for rule in self.waf_custom_rules]

    # -- slash commands --------------------------------------------------
    def run_command(self, raw: str) -> CommandResult:
        stripped = raw.strip()
        if not stripped:
            return CommandResult(feedback=self.feedback_message)
        if not stripped.startswith("/"):
            message = "命令以 / 开头；输入 /help 查看用法"
            self.set_feedback(message)
            return CommandResult(feedback=message)

        parts = stripped.split()
        command = parts[0].lower()
        args = parts[1:]

        if command == "/db":
            if not args:
                current = self.dialect.display_name
                message = (
                    f"当前 {current}；可用 mysql / mssql / postgresql / oracle / sqlite"
                )
                self.set_feedback(message)
                return CommandResult(feedback=message)
            if len(args) != 1:
                message = "用法：/db mysql|mssql|postgresql|oracle|sqlite"
                self.set_feedback(message)
                return CommandResult(feedback=message)
            previous = self.dialect.name
            self.switch_dialect(args[0])
            return CommandResult(
                feedback=self.feedback_message,
                dialect_changed=self.dialect.name != previous,
            )

        if command == "/completion":
            if not args:
                state = "开" if self.completion_enabled else "关"
                message = f"补全当前为{state}；用法 /completion on|off"
                self.set_feedback(message)
                return CommandResult(feedback=message)
            action = args[0].lower()
            if action in {"on", "off"}:
                desired = action == "on"
                if desired != self.completion_enabled:
                    self.toggle_completion()
                else:
                    self.set_feedback(
                        f"补全已经是{'开启' if desired else '关闭'}状态"
                    )
                return CommandResult(feedback=self.feedback_message)
            message = "用法：/completion on|off"
            self.set_feedback(message)
            return CommandResult(feedback=message)

        if command == "/clear":
            if self.text:
                update = self.load_text(
                    "", 0, feedback="输入区已清空"
                )
                return CommandResult(
                    feedback=update.feedback, editor_update=update
                )
            message = "输入区已经为空"
            self.set_feedback(message)
            return CommandResult(feedback=message)

        if command == "/adapt":
            update = self.adapt_sql()
            return CommandResult(
                feedback=self.feedback_message, editor_update=update
            )

        if command == "/reference":
            return CommandResult(action="reference")
        if command == "/metadata":
            return CommandResult(action="metadata")
        if command == "/help":
            message = "快捷键与命令见帮助提示"
            self.set_feedback(message)
            return CommandResult(feedback=message, action="help")

        message = f"未知命令：{command}；输入 /help 查看用法"
        self.set_feedback(message)
        return CommandResult(feedback=message)

    # -- copy / metadata helpers -----------------------------------------
    def mark_copy_result(self, text: str, label: str) -> tuple[bool, str]:
        ok, message = copy_feedback(text, label)
        self.set_feedback(message)
        return ok, message

    @staticmethod
    def offsets_to_location(text: str, offset: int) -> tuple[int, int]:
        return offset_to_location(text, offset)

    @staticmethod
    def location_to_offset(text: str, row: int, column: int) -> int:
        return location_to_offset(text, row, column)
