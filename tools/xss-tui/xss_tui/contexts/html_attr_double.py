"""Double-quoted HTML attribute value context."""

from __future__ import annotations

from .base import ContextIssue, ContextProfile


class HtmlAttrDoubleContext(ContextProfile):
    id = "html_attr_double"
    name = "HTML 属性（双引号）"
    short_name = "双引号属性"
    category = "HTML 属性"
    description = "payload 位于双引号包围的属性值内。"
    probe_skeleton = '">{MARKER}'
    close_method = '用 "> 闭合引号与标签，再注入新标签或属性。'
    recommended_encoding = "属性内用 HTML 实体；URL 值可叠加 URL 编码。"
    pitfalls = "只写 > 不会逃出双引号属性；< 未闭合前仍是属性文本。"
    escape_label = "双引号属性逃逸骨架"
    recommended_techniques = (
        "enc_html_decimal",
        "tag_self_closing",
        "tag_attr_unquoted",
        "enc_space_slash",
        "enc_html_entity_pad",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if self._is_escaped(payload):
            return payload
        return f'">{payload}'

    @staticmethod
    def _is_escaped(payload: str) -> bool:
        stripped = payload.lstrip()
        return stripped.startswith('">') or stripped.startswith('"')

    def is_native(self, payload: str) -> bool:
        return payload.lstrip().startswith('">')

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        if "<" in payload and not self._is_escaped(payload):
            return ContextIssue(
                "检测到标签片段，但当前位于双引号属性值内；需要先闭合属性引号和标签。",
                f'">{payload}',
                "属性未闭合",
            )
        return None
