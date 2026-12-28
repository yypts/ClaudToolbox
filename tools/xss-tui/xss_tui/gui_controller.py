"""Non-UI state and helper logic for the CustomTkinter GUI.

Everything in this module is pure Python (no tkinter imports), so it can be
unit-tested headlessly and keeps the GUI widgets thin.
"""

from __future__ import annotations

from dataclasses import dataclass

from .autocomplete import CompletionCandidate, CompletionEngine
from .context_builder import BuildResult, build_result
from .encoders import CodecSpec, get_codec
from .filters_catalog import FilterAssumption
from .params import get_param_mode
from .placeholders import PlaceholderSession, PlaceholderSpan, find_placeholders
from .recommender import RecommendationResult, recommend
from .registry import Registry
from .search import SearchHit, search_registry
from .transforms.base import Transform


@dataclass(frozen=True)
class StatusInfo:
    context: str
    browser: str
    chain: str
    filters: str
    length: str
    message: str
    length_exceeded: bool = False
    has_conflict: bool = False


class GuiController:
    """Mutable workbench state shared by the GUI views."""

    def __init__(
        self,
        registry: Registry,
        *,
        initial_context: str = "html_text",
        initial_browser: str = "chrome",
    ) -> None:
        self.registry = registry
        self.context = registry.contexts.get(initial_context) or registry.contexts_list[0]
        self.browser = registry.browsers.get(initial_browser) or registry.browsers_list[0]
        self.baseline_browser = registry.browsers.get("chrome") or self.browser

        self.selected_techniques: list[str] = []
        self.parameter_mode = "raw"
        self.param_name = "q"
        self.filter_state: dict[str, bool] = {
            item.id: False for item in registry.filters
        }
        self.length_limit = 0
        self.raw_text = ""

        self.completion_enabled = True
        self.completion_engine = CompletionEngine(registry, max_results=10)
        self.completion_items: list[CompletionCandidate] = []
        self.completion_index = 0
        self.completion_visible = False

        self.build_result: BuildResult | None = None
        self.preview_text = ""
        self.recommendation_result: RecommendationResult | None = None
        self.feedback_message = ""
        self._placeholder_session: PlaceholderSession | None = None

        self.codec_id = "html_decimal"
        self.codec_result_text = ""

    # -- options -------------------------------------------------------------
    def context_options(self) -> list[tuple[str, str]]:
        return [(item.name, item.id) for item in self.registry.contexts_list]

    def browser_options(self) -> list[tuple[str, str]]:
        return [(item.name, item.id) for item in self.registry.browsers_list]

    def param_mode_options(self) -> list[tuple[str, str]]:
        from .params import PARAM_MODES

        return [(mode.name, mode.id) for mode in PARAM_MODES]

    def codec_options(self) -> list[tuple[str, str]]:
        from .encoders import codec_names

        return list(codec_names())

    # -- context / browser ---------------------------------------------------
    def switch_context(self, context_id: str, *, announce: bool = True) -> bool:
        new_context = self.registry.contexts.get(context_id)
        if new_context is None or new_context.id == self.context.id:
            return False
        self.context = new_context
        if announce:
            self.feedback_message = f"上下文已切换为 {new_context.name}"
        return True

    def switch_browser(self, browser_id: str, *, announce: bool = True) -> bool:
        new_browser = self.registry.browsers.get(browser_id)
        if new_browser is None or new_browser.id == self.browser.id:
            return False
        self.browser = new_browser
        if announce:
            self.feedback_message = (
                f"浏览器已切换为 {new_browser.name}；"
                f"{new_browser.brief_difference(self.baseline_browser)}"
            )
        return True

    def set_param_mode(self, mode_id: str) -> bool:
        if mode_id == self.parameter_mode:
            return False
        mode = get_param_mode(mode_id)
        self.parameter_mode = mode.id
        self.feedback_message = f"参数形态已切换为 {mode.name}：{mode.description}"
        return True

    def set_param_name(self, value: str) -> None:
        self.param_name = (value or "").strip() or "q"

    def set_length_limit(self, value: int | str) -> int:
        try:
            limit = max(0, int(str(value).strip() or 0))
        except (TypeError, ValueError):
            limit = 0
        self.length_limit = limit
        return limit

    def current_length_limit(self) -> int:
        return max(0, int(self.length_limit or 0))

    def context_equivalent(self, raw: str) -> tuple[str, str]:
        """Return ("replace", skeleton) or ("message", feedback)."""

        if not raw:
            return "message", "输入区为空，没有可替换的骨架"
        issue = self.context.compatibility_issue(raw)
        if issue is None:
            return "message", "当前输入已是该上下文的原生写法，无需替换"
        return "replace", issue.equivalent

    # -- filters -------------------------------------------------------------
    def active_filter_ids(self) -> list[str]:
        return [
            item.id
            for item in self.registry.filters
            if self.filter_state.get(item.id, False)
        ]

    def active_filter_count(self) -> int:
        return len(self.active_filter_ids())

    def set_filter(self, filter_id: str, value: bool, *, announce: bool = True) -> bool:
        if filter_id not in self.filter_state:
            return False
        if self.filter_state[filter_id] == value:
            return False
        self.filter_state[filter_id] = value
        if announce:
            item = next(
                (f for f in self.registry.filters if f.id == filter_id), None
            )
            name = item.name if item is not None else filter_id
            self.feedback_message = (
                f"过滤器假设已{'勾选' if value else '取消'}：{name}；推荐与冲突提示已刷新"
            )
        return True

    # -- transforms ----------------------------------------------------------
    def selected_transform_objects(self) -> list[Transform]:
        result: list[Transform] = []
        for transform_id in self.selected_techniques:
            transform = self.registry.transforms.get(transform_id)
            if transform is not None:
                result.append(transform)
        return result

    def add_transform(self, transform_id: str, *, announce: bool = True) -> bool:
        transform = self.registry.transforms.get(transform_id)
        if transform is None:
            self.feedback_message = f"未知技术：{transform_id}"
            return False
        if transform_id in self.selected_techniques:
            if announce:
                self.feedback_message = f"「{transform.name}」已在技术链中"
            return False
        self.selected_techniques.append(transform_id)
        if announce:
            self.feedback_message = f"已应用技术：{transform.name}"
        return True

    def toggle_transform(self, transform_id: str, enabled: bool) -> bool:
        transform = self.registry.transforms.get(transform_id)
        if transform is None:
            return False
        if enabled:
            if transform_id in self.selected_techniques:
                return False
            self.selected_techniques.append(transform_id)
            self.feedback_message = f"已应用技术：{transform.name}"
            return True
        if transform_id not in self.selected_techniques:
            return False
        self.selected_techniques.remove(transform_id)
        self.feedback_message = f"已移除技术：{transform.name}；技术链已重算"
        return True

    def remove_transform_index(self, index: int) -> bool:
        if index < 0 or index >= len(self.selected_techniques):
            return False
        transform_id = self.selected_techniques.pop(index)
        transform = self.registry.transforms.get(transform_id)
        name = transform.name if transform is not None else transform_id
        self.feedback_message = f"已移除技术：{name}；后续步骤已基于当前输入重算"
        return True

    def clear_selected_transforms(self, *, announce: bool = True) -> bool:
        if not self.selected_techniques:
            if announce:
                self.feedback_message = "技术链已为空"
            return False
        self.selected_techniques.clear()
        if announce:
            self.feedback_message = "技术链已清空"
        return True

    def set_selected_transforms(
        self, transform_ids: list[str] | tuple[str, ...], *, feedback: str = ""
    ) -> list[str]:
        valid = [
            tid for tid in transform_ids if tid in self.registry.transforms
        ]
        self.selected_techniques = list(dict.fromkeys(valid))
        if feedback:
            self.feedback_message = feedback
        return list(self.selected_techniques)

    def apply_strategy(self, strategy_id: str) -> bool:
        strategy = next(
            (s for s in self.registry.strategies if s.id == strategy_id), None
        )
        if strategy is None:
            self.feedback_message = f"未知策略：{strategy_id}"
            return False
        if not strategy.technique_ids:
            self.set_selected_transforms([])
            self.feedback_message = (
                f"策略「{strategy.name}」：{strategy.chain_label}。"
                f"{strategy.note or '该策略为知识提示，不自动叠加变形。'}"
            )
            return True
        names = []
        for transform_id in strategy.technique_ids:
            transform = self.registry.transforms.get(transform_id)
            names.append(transform.name if transform is not None else transform_id)
        self.set_selected_transforms(strategy.technique_ids)
        self.feedback_message = (
            f"已应用策略「{strategy.name}」：{strategy.chain_label}"
            f"（{len(names)} 步，可继续微调）"
        )
        return True

    def strategy_by_id(self, strategy_id: str):
        return next(
            (s for s in self.registry.strategies if s.id == strategy_id), None
        )

    # -- build / recommend ---------------------------------------------------
    def set_raw_text(self, text: str) -> None:
        old = self.raw_text
        self.raw_text = text
        if old != text:
            self.notify_text_change(text)

    def refresh_snapshot(self) -> dict:
        """Copy the workbench state so a worker thread can compute safely."""

        return {
            "context": self.context,
            "browser": self.browser,
            "baseline_browser": self.baseline_browser,
            "raw": self.raw_text,
            "transforms": tuple(self.selected_transform_objects()),
            "param_mode_id": self.parameter_mode,
            "param_name": self.param_name,
            "selected_ids": tuple(self.selected_techniques),
            "active_filters": tuple(self.active_filter_ids()),
            "length_limit": self.current_length_limit(),
        }

    def compute_refresh_from_snapshot(
        self, snapshot: dict
    ) -> tuple[BuildResult, RecommendationResult]:
        build = build_result(
            context=snapshot["context"],
            browser=snapshot["browser"],
            raw=snapshot["raw"],
            transforms=snapshot["transforms"],
            param_mode_id=snapshot["param_mode_id"],
            param_name=snapshot["param_name"],
        )
        recommendation = recommend(
            self.registry,
            context=snapshot["context"],
            browser=snapshot["browser"],
            selected_ids=snapshot["selected_ids"],
            active_filters=snapshot["active_filters"],
            final_payload=build.preview,
            length_limit=snapshot["length_limit"],
            baseline_browser=snapshot["baseline_browser"],
        )
        return build, recommendation

    def compute_refresh(
        self, raw: str
    ) -> tuple[BuildResult, RecommendationResult]:
        snapshot = self.refresh_snapshot()
        snapshot["raw"] = raw
        return self.compute_refresh_from_snapshot(snapshot)

    def apply_refresh(
        self, build: BuildResult, recommendation: RecommendationResult
    ) -> None:
        self.build_result = build
        self.preview_text = build.preview
        self.recommendation_result = recommendation

    def refresh(self) -> tuple[BuildResult, RecommendationResult]:
        build, recommendation = self.compute_refresh(self.raw_text)
        self.apply_refresh(build, recommendation)
        return build, recommendation

    def ready_message(self) -> str:
        issues = self.registry.issues
        if issues:
            return (
                f"就绪 · 加载 {len(self.registry.loaded_files)} 个外部预设文件 · "
                f"{len(issues)} 条预设提示（见右栏“假设”页）"
            )
        return (
            f"就绪 · {len(self.registry.contexts)} 上下文 / "
            f"{len(self.registry.browsers)} 浏览器 / "
            f"{len(self.registry.transforms)} 技术 / "
            f"{len(self.registry.events)} 事件 / {len(self.registry.templates)} 模板 · 全程离线"
        )

    # -- completion ----------------------------------------------------------
    def completion_candidates(
        self, text: str, cursor_offset: int
    ) -> list[CompletionCandidate]:
        try:
            return self.completion_engine.candidates(
                text,
                cursor_offset,
                context=self.context,
                browser=self.browser,
                active_filters=tuple(self.active_filter_ids()),
            )
        except Exception:
            return []

    def set_completion_results(
        self, candidates: list[CompletionCandidate]
    ) -> None:
        if not candidates or not self.completion_enabled:
            self.close_completion()
            return
        self.completion_items = list(candidates)
        self.completion_index = 0
        self.completion_visible = True

    def move_completion(self, step: int) -> bool:
        if not self.completion_items:
            return False
        total = len(self.completion_items)
        self.completion_index = (self.completion_index + step) % total
        return True

    def current_completion(self) -> CompletionCandidate | None:
        if not self.completion_items:
            return None
        total = len(self.completion_items)
        if not 0 <= self.completion_index < total:
            self.completion_index = 0
        return self.completion_items[self.completion_index]

    def close_completion(self) -> None:
        self.completion_items = []
        self.completion_index = 0
        self.completion_visible = False

    def toggle_completion(self) -> bool:
        self.completion_enabled = not self.completion_enabled
        if not self.completion_enabled:
            self.close_completion()
            self.feedback_message = "补全已关闭"
        else:
            self.feedback_message = "补全已开启"
        return self.completion_enabled

    # -- placeholders --------------------------------------------------------
    def activate_placeholder_span(
        self,
        span: PlaceholderSpan,
        *,
        full_text: str,
        region_start: int,
        region_end: int,
    ) -> None:
        self._placeholder_session = PlaceholderSession(
            region_start=region_start,
            region_end=region_end,
            active_start=span.start,
            active_end=span.end,
            last_text_length=len(full_text),
        )

    def select_first_placeholder(
        self, full_text: str, region_start: int, region_end: int
    ) -> PlaceholderSpan | None:
        spans = find_placeholders(full_text, region_start, region_end)
        if not spans:
            self._placeholder_session = None
            return None
        self.activate_placeholder_span(
            spans[0],
            full_text=full_text,
            region_start=region_start,
            region_end=region_end,
        )
        return spans[0]

    def advance_placeholder(
        self, text: str, selection_end_offset: int
    ) -> PlaceholderSpan | None:
        session = self._placeholder_session
        if session is None:
            return None
        selection_end_offset = max(0, min(selection_end_offset, len(text)))
        region_end = min(
            len(text),
            max(session.region_end, selection_end_offset, session.active_end),
        )
        matches = find_placeholders(text, selection_end_offset, region_end)
        if not matches:
            matches = [
                span
                for span in find_placeholders(text, session.active_start, region_end)
                if span.start >= selection_end_offset
            ]
        if not matches:
            self._placeholder_session = None
            self.feedback_message = "已到最后一个占位符"
            return None
        span = matches[0]
        self.activate_placeholder_span(
            span,
            full_text=text,
            region_start=session.region_start,
            region_end=region_end,
        )
        self.feedback_message = f"光标已定位占位符 {{{span.name}}}"
        return span

    def notify_text_change(self, text: str) -> None:
        session = self._placeholder_session
        if session is None:
            return
        if len(text) < session.region_start:
            self._placeholder_session = None
            return
        delta = len(text) - session.last_text_length
        if delta:
            session.region_end = max(
                session.region_start, min(len(text), session.region_end + delta)
            )
            session.last_text_length = len(text)

    def clear_placeholder_session(self) -> None:
        self._placeholder_session = None

    # -- codec ---------------------------------------------------------------
    def selected_codec(self) -> CodecSpec:
        return get_codec(self.codec_id) or get_codec("html_decimal")

    def set_codec(self, codec_id: str) -> bool:
        if codec_id == self.codec_id:
            return False
        spec = get_codec(codec_id)
        if spec is None:
            return False
        self.codec_id = spec.id
        self.feedback_message = f"编码辅助方式：{spec.name} — {spec.description}"
        return True

    def run_codec(self, direction: str, source: str) -> tuple[bool, str]:
        spec = self.selected_codec()
        if not source:
            self.feedback_message = (
                "编码辅助：来源为空；可先载入输入区/预览，或直接填写辅助输入框"
            )
            return False, ""
        try:
            if direction == "decode":
                if spec.decode is None:
                    self.feedback_message = (
                        f"「{spec.name}」没有解码方向（仅支持字节视图/编码）"
                    )
                    return False, ""
                result = spec.decode_text(source)
            else:
                result = spec.encode(source)
        except Exception as exc:
            self.feedback_message = (
                f"「{spec.name}」{'解码' if direction == 'decode' else '编码'}失败：{exc}"
            )
            return False, ""
        self.codec_result_text = result
        self.feedback_message = (
            f"已对来源执行「{spec.name}」{'解码' if direction == 'decode' else '编码'}"
            f"（{len(result)} 字符）；可插入输入区"
        )
        return True, result

    # -- search --------------------------------------------------------------
    def search(self, query: str, limit: int = 14) -> list[SearchHit]:
        if not query.strip():
            return []
        return search_registry(
            self.registry,
            query,
            current_context=self.context.id,
            current_browser=self.browser.id,
            limit=limit,
        )

    def apply_search_hit(self, hit: SearchHit) -> tuple[str, str, str]:
        """Execute a search hit; returns ("insert", skeleton, label) or ("none", "", "")."""

        if hit.action == "switch_context":
            self.switch_context(hit.target_id, announce=False)
            self.feedback_message = f"已切换上下文：{hit.label}"
        elif hit.action == "switch_browser":
            self.switch_browser(hit.target_id, announce=False)
            self.feedback_message = f"已切换浏览器：{hit.label}"
        elif hit.action == "add_transform":
            self.add_transform(hit.target_id)
        elif hit.action == "toggle_filter":
            new_value = not self.filter_state.get(hit.target_id, False)
            self.set_filter(hit.target_id, new_value)
        elif hit.action == "apply_strategy":
            self.apply_strategy(hit.target_id)
        elif hit.action == "insert":
            return "insert", hit.insert, hit.label
        elif hit.action == "info":
            self.feedback_message = f"{hit.kind_label} · {hit.label}：{hit.detail}"
        return "none", "", ""

    # -- templates -----------------------------------------------------------
    def template_matches_query(self, template, query: str) -> bool:
        if not query:
            return True
        return query.casefold() in template.searchable_text().casefold()

    def filtered_templates(self, query: str = "") -> list:
        active_filters = tuple(self.active_filter_ids())
        allowed = self.registry.templates_for(
            self.context.id,
            self.browser.id,
            active_filters,
            apply_filter_conflicts=True,
        )
        query = query.strip()
        return [t for t in allowed if self.template_matches_query(t, query)]

    # -- status --------------------------------------------------------------
    def status_info(self) -> StatusInfo:
        chain_count = len(self.selected_techniques)
        filter_count = self.active_filter_count()
        preview = self.preview_text or ""
        limit = self.current_length_limit()
        exceeded = bool(limit and len(preview) > limit)
        length_text = f"长度 {len(preview)}"
        if limit:
            length_text += f" / {limit}"
        if exceeded:
            length_text += " ⚠ 超长"

        message = self.feedback_message or "就绪"
        has_conflict = False
        rec = self.recommendation_result
        if rec is not None and rec.conflicts:
            message = f"{message} · ⚠ {rec.conflicts[0]}"
            has_conflict = True
        elif rec is not None and rec.items:
            suggestions = "、".join(item.name for item in rec.items[:3])
            message = f"{message} · 推荐：{suggestions}"

        browser_text = f"浏览器 {self.browser.name}" + (
            "（历史）" if self.browser.legacy else ""
        )
        return StatusInfo(
            context=f"上下文 {self.context.name}",
            browser=browser_text,
            chain=f"技术 {chain_count} 步",
            filters=f"假设 {filter_count} 项",
            length=length_text,
            message=message,
            length_exceeded=exceeded,
            has_conflict=has_conflict,
        )

    # -- plain-text knowledge renderers -------------------------------------
    def context_detail_text(self, context=None) -> str:
        item = context or self.context
        lines = ["注入上下文", item.name]
        if item.description:
            lines.append(item.description)
        lines.append(f"▸ 探测骨架：{item.probe_skeleton}")
        if item.probe_alt:
            lines.append(f"▸ 旧 IE 变体：{item.probe_alt}（仅知识提示）")
        lines.append(f"▸ 闭合/逃逸：{item.close_method}")
        lines.append(f"▸ 推荐编码：{item.recommended_encoding}")
        lines.append(f"▸ 常见坑点：{item.pitfalls}")
        if item.recommended_techniques:
            names = [
                self.registry.transforms[tid].name
                for tid in item.recommended_techniques
                if tid in self.registry.transforms
            ]
            if names:
                lines.append("▸ 常用技术：" + "、".join(names))
        return "\n".join(lines)

    def browser_summary_text(self, browser=None) -> str:
        item = browser or self.browser
        lines = [
            "浏览器解析器",
            f"{item.name}  ·  {item.engine}",
        ]
        if item.legacy:
            lines.append("历史兼容提示：仅作知识索引，不生成完整利用链。")
        lines.append(item.short_summary)
        lines.append(f"▸ javascript:：{item.javascript_note}")
        lines.append(f"▸ data:：{item.data_note}")
        lines.append(f"▸ srcdoc：{item.srcdoc_note}")
        lines.append(
            "完整解析要点、支持/弃用向量、编码怪癖与 DOM sink 说明见 Ctrl+D 速查表。"
        )
        return "\n".join(lines)

    def browser_brief_text(self) -> str:
        return self.browser.brief_difference(self.baseline_browser)

    def reference_summary_text(self) -> str:
        context = self.context
        browser = self.browser
        lines = [
            "上下文 / 浏览器差异速查",
            f"已加载 {len(self.registry.contexts)} 个上下文 · "
            f"{len(self.registry.browsers)} 个浏览器 · "
            f"{len(self.registry.mxss)} 条 mXSS 骨架",
            f"▾ 当前上下文：{context.name}",
            f"  探测骨架：{context.probe_skeleton}",
        ]
        if context.probe_alt:
            lines.append(f"  旧 IE 变体：{context.probe_alt}（仅知识提示）")
        lines.extend(
            [
                f"  闭合方式：{context.close_method}",
                f"  推荐编码：{context.recommended_encoding}",
                f"  常见坑点：{context.pitfalls}",
                f"▾ 当前浏览器：{browser.name}",
                f"  引擎：{browser.engine}",
                f"  {browser.short_summary}",
                f"  javascript: {browser.javascript_note}",
                f"  data: {browser.data_note}",
                f"  srcdoc: {browser.srcdoc_note}",
                "按 Ctrl+D 或点击下方按钮打开完整只读速查表"
                f"（{len(self.registry.contexts)} 个上下文 / "
                f"{len(self.registry.browsers)} 个浏览器）。",
            ]
        )
        return "\n".join(lines)

    def csp_waf_text(self) -> str:
        lines = [
            "CSP / WAF / 响应头 / 字符集 提示",
            "仅知识索引：不指纹识别、不发送请求、不自动绕过。",
            "",
            "▾ CSP 指令与关键字",
        ]
        for item in self.registry.csp:
            lines.append(f"• {item.name}（{item.kind}）：{item.summary}")
            if item.note:
                lines.append(f"  {item.note}")
        lines.append("")
        lines.append("▾ 常见 WAF 类别")
        for item in self.registry.waf_categories:
            lines.append(f"• {item.name}：{item.summary}")
            lines.append(f"  {item.hint}")
        lines.append("")
        lines.append("▾ 响应头提示")
        for item in self.registry.headers:
            lines.append(f"• {item.name}：{item.summary}")
            lines.append(f"  {item.note}")
        lines.append("")
        lines.append("▾ 字符集提示")
        for item in self.registry.charsets:
            lines.append(f"• {item.name}：{item.summary}")
            lines.append(f"  {item.note}")
        return "\n".join(lines)

    def sink_panel_text(self) -> str:
        lines = ["DOM sink 速查（知识索引，不生成利用链）"]
        by_category = self.registry.sinks_by_category()
        labels = {
            "html": "HTML sink",
            "js": "JS 执行 sink",
            "url": "URL sink",
            "framework": "框架特定提示",
        }
        for category in ("html", "js", "url", "framework"):
            entries = by_category.get(category, [])
            if not entries:
                continue
            lines.append("")
            lines.append(f"▾ {labels.get(category, category)} · {len(entries)}")
            for entry in entries:
                lines.append(f"• {entry.name} — {entry.risk}")
                if entry.note:
                    lines.append(f"  {entry.note}")
        for category, entries in by_category.items():
            if category in {"html", "js", "url", "framework"}:
                continue
            lines.append("")
            lines.append(f"▾ {category} · {len(entries)}")
            for entry in entries:
                lines.append(f"• {entry.name} — {entry.risk}")
        return "\n".join(lines)

    def clobber_panel_text(self) -> str:
        lines = ["DOM clobbering 提示（仅知识索引，不生成完整链）"]
        for hint in self.registry.clobbering:
            lines.append(f"• {hint.name} — {hint.note}")
        lines.append("")
        lines.append("框架特定 raw sink 提示")
        for hint in self.registry.framework_hints:
            lines.append(f"• {hint.name} — {hint.note}")
        return "\n".join(lines)

    def mxss_panel_text(self) -> str:
        lines = [
            "mXSS 解析差异速查（脱敏骨架，{JSCode} 保持未替换）",
            "实际可达性依赖具体解析器、清洗器与版本；以下仅为结构对照，不保证触发。",
        ]
        for mxss in self.registry.mxss:
            warning = mxss.context_warning(self.context.id)
            lines.append("")
            lines.append(f"▾ {mxss.name}")
            if warning:
                lines.append(f"⚠ {warning}")
            lines.append(f"骨架：{mxss.skeleton}")
            lines.append(f"browser_support：{mxss.browser_support}")
            lines.append("prerequisites：" + "；".join(mxss.prerequisites))
            lines.append(f"parser_notes：{mxss.parser_notes}")
        return "\n".join(lines)

    def transform_detail_text(self, transform: Transform) -> str:
        lines = [transform.name, transform.description]
        if transform.example:
            lines.append(f"示例：{transform.example}")
        lines.append(
            "适用假设：" + ("、".join(transform.applicable_when) or "通用")
        )
        if transform.context_scope:
            names = [
                self.registry.contexts[cid].name
                for cid in transform.context_scope
                if cid in self.registry.contexts
            ]
            lines.append(
                "上下文范围："
                + ("、".join(names) or "、".join(transform.context_scope))
            )
        if transform.browser_scope:
            names = [
                self.registry.browsers[bid].name
                for bid in transform.browser_scope
                if bid in self.registry.browsers
            ]
            lines.append(
                "浏览器范围："
                + ("、".join(names) or "、".join(transform.browser_scope))
            )
        if transform.legacy_only:
            lines.append("仅历史/旧 IE 知识提示，不生成完整利用链。")
        if transform.risk_note:
            lines.append(f"原理与注意：{transform.risk_note}")
        return "\n".join(lines)

    def filter_detail_text(self, item: FilterAssumption) -> str:
        return (
            f"{item.name}\n{item.description}\n建议：{item.hint}"
        )

    def preset_issues_text(self) -> str:
        issues = self.registry.issues
        if not issues:
            return "预设引用校验：通过"
        lines = ["预设加载提示"]
        for issue in issues[:6]:
            lines.append(f"• {issue}")
        if len(issues) > 6:
            lines.append(f"… 另有 {len(issues) - 6} 条")
        return "\n".join(lines)


__all__ = ["GuiController", "StatusInfo"]
