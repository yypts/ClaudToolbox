"""Markdown rendering context."""

from __future__ import annotations

import re

from .base import ContextIssue, ContextProfile

_SCHEME = re.compile(r"^(?:javascript|data|vbscript):", re.I)


class MarkdownContext(ContextProfile):
    id = "markdown"
    name = "Markdown"
    short_name = "Markdown"
    category = "Markdown"
    description = "payload 位于 Markdown 文本中，渲染器可能放行链接或原始 HTML。"
    probe_skeleton = "[{MARKER}](javascript:{JSCode})"
    close_method = "使用 Markdown 链接语法 [text](javascript:...) 或原始 HTML。"
    recommended_encoding = "URL 编码、协议大小写/实体；取决于 Markdown 渲染器。"
    pitfalls = "不同渲染器对 javascript: 链接与原始 HTML 的策略不同；现代渲染器通常清洗链接协议。"
    escape_label = "Markdown 链接骨架"
    recommended_techniques = (
        "enc_mixed_case_protocol",
        "enc_url_single",
        "enc_html_decimal",
        "tag_details_ontoggle",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.lstrip()
        if stripped.startswith("<") or "](" in stripped or stripped.startswith("["):
            return payload
        if _SCHEME.match(stripped):
            return f"[x]({payload})"
        return f"[{payload}](javascript:{{JSCode}})"

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        if _SCHEME.match(stripped) and not stripped.startswith("["):
            return ContextIssue(
                "Markdown 文本中的裸协议只是文字；需要放进链接目标位置。",
                f"[x]({payload})",
                "Markdown 裸协议",
            )
        return None
