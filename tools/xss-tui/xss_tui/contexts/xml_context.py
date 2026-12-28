"""XML document context."""

from __future__ import annotations

from .base import ContextIssue, ContextProfile


class XmlContext(ContextProfile):
    id = "xml"
    name = "XML"
    short_name = "XML"
    category = "XML"
    description = "payload 位于 XML 文档或 XML 响应中。"
    probe_skeleton = "<{TAG}>{MARKER}</{TAG}>"
    close_method = "使用合法 XML 标签/命名空间闭合；注意 CDATA 与实体差异。"
    recommended_encoding = "XML/HTML 实体、编码差异；SVG/MathML 命名空间。"
    pitfalls = "严格 XML 解析器不接受 HTML 的容错写法；命名空间和 Content-Type 决定解析路径。"
    escape_label = "XML 标签骨架"
    recommended_techniques = (
        "tag_xml_onload",
        "tag_svg_namespace",
        "enc_html_decimal",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if payload.lstrip().startswith("<"):
            return payload
        return f"<x>{payload}</x>"

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        lowered = stripped.lower()
        if lowered.startswith(("javascript:", "data:", "vbscript:")):
            return ContextIssue(
                "XML 文本节点中的裸协议不会作为 URL 执行；需要带命名空间的元素或属性载体。",
                f'<a xmlns="http://www.w3.org/1999/xhtml" href="{payload}">{{MARKER}}</a>',
                "XML 裸协议",
            )
        return None
