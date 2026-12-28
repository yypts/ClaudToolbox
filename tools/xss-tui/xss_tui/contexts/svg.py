"""SVG namespace context."""

from __future__ import annotations

import html
import re

from .base import ContextIssue, ContextProfile

_SCHEME = re.compile(r"^(?:javascript|data|vbscript):", re.I)


class SvgContext(ContextProfile):
    id = "svg"
    name = "SVG"
    short_name = "SVG"
    category = "SVG"
    description = "payload 位于 SVG 文档或内联 <svg> 子树中，解析规则与 HTML 有差异。"
    probe_skeleton = "<svg onload={MARKER}>"
    close_method = "在 SVG 命名空间内使用 onload、animate、a xlink:href 等载体。"
    recommended_encoding = "XML 实体、命名空间大小写混合、事件名编码。"
    pitfalls = "HTML 解析器与 XML 解析器对自闭合、CDATA、foreignObject 的处理不同；onload 受 CSP 影响。"
    escape_label = "SVG 事件骨架"
    recommended_techniques = (
        "tag_svg_onload",
        "enc_mixed_case_event",
        "tag_svg_namespace",
        "enc_html_hex",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.lstrip()
        if stripped.startswith("<"):
            return payload
        return f'<svg onload="{html.escape(payload, quote=True)}">'

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        if _SCHEME.match(stripped):
            return ContextIssue(
                "SVG 文本中的裸协议不会执行；需要 SVG 事件属性或 xlink:href 载体。",
                f'<svg><a href="{payload}"><text>{{MARKER}}</text></a></svg>',
                "SVG 裸协议",
            )
        return None
