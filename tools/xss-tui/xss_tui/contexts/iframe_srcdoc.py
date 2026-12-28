"""iframe srcdoc nested-document context."""

from __future__ import annotations

import html
import re

from .base import ContextIssue, ContextProfile

_SCHEME = re.compile(r"^(?:javascript|data):", re.I)


class IframeSrcdocContext(ContextProfile):
    id = "iframe_srcdoc"
    name = "iframe srcdoc"
    short_name = "iframe srcdoc"
    category = "iframe"
    description = "payload 进入 iframe 的 srcdoc 属性，作为嵌套 HTML 文档解析。"
    probe_skeleton = '<iframe srcdoc="{MARKER}">'
    close_method = "用 HTML 转义嵌入 srcdoc 属性值；嵌套文档内按 HTML 解析。"
    recommended_encoding = "属性层 HTML 实体 + 嵌套层 HTML 实体；注意 sandbox 与 CSP。"
    pitfalls = "父文档先做属性解析，srcdoc 内再按 HTML 解析；sandbox 无 allow-scripts 时不执行脚本。"
    escape_label = "iframe srcdoc 嵌套骨架"
    recommended_techniques = (
        "tag_iframe_srcdoc",
        "enc_html_decimal",
        "enc_mixed_case_tag",
        "enc_url_single",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.lstrip()
        if stripped.lower().startswith("<iframe") or "srcdoc=" in stripped.lower():
            return payload
        return f'<iframe srcdoc="{html.escape(payload, quote=True)}">'

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        if _SCHEME.match(stripped):
            return ContextIssue(
                "srcdoc 需要嵌套 HTML 片段，而不是裸协议；可改为嵌套 HTML 骨架。",
                '<iframe srcdoc="<script>{JSCode}</script>"></iframe>',
                "srcdoc 裸协议",
            )
        return None
