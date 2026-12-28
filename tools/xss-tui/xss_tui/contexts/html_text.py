"""HTML text-node injection context."""

from __future__ import annotations

import re

from .base import ContextIssue, ContextProfile

_BARE_SCHEME = re.compile(r"^(?:javascript|data|vbscript|livescript|mocha)\s*:", re.I)


class HtmlTextContext(ContextProfile):
    id = "html_text"
    name = "HTML 文本"
    short_name = "文本"
    category = "HTML"
    description = "payload 直接落在 HTML 文本节点中，标签会被解析器识别。"
    probe_skeleton = "<{TAG}>{MARKER}</{TAG}>"
    close_method = "无需闭合；直接给出标签或事件载体。"
    recommended_encoding = "HTML 十进制/十六进制实体；空格受限时用 / 分隔。"
    pitfalls = (
        "裸 javascript: 在文本节点里只是文字；<script> 常被清洗，优先考虑事件载体。"
    )
    escape_label = "文本节点骨架"
    recommended_techniques = (
        "enc_html_decimal",
        "enc_html_hex",
        "tag_details_ontoggle",
        "tag_svg_namespace",
        "enc_space_slash",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        return payload

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        if _BARE_SCHEME.match(stripped) and "<" not in stripped:
            return ContextIssue(
                "当前为 HTML 文本上下文：裸协议字符串会被当作普通文本，需要标签载体。",
                f'<a href="{payload}">{{MARKER}}</a>',
                "裸协议",
            )
        return None
