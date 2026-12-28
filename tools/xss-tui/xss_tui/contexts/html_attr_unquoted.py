"""Unquoted HTML attribute value context."""

from __future__ import annotations

from .base import ContextIssue, ContextProfile


class HtmlAttrUnquotedContext(ContextProfile):
    id = "html_attr_unquoted"
    name = "HTML 属性（无引号）"
    short_name = "无引号属性"
    category = "HTML 属性"
    description = "payload 位于无引号属性值内；空格或 / 会结束属性值。"
    probe_skeleton = " {ATTR}={MARKER}"
    close_method = "用空格、/ 或 > 结束当前属性值，再注入新属性。"
    recommended_encoding = "HTML 实体；优先把空格换成 / 或制表符。"
    pitfalls = "无引号值不能包含空格、引号、=、<、> 等字符；需要分隔符才能追加属性。"
    escape_label = "无引号属性分隔骨架"
    recommended_techniques = (
        "enc_space_slash",
        "tag_attr_unquoted",
        "enc_space_tab",
        "tag_self_closing",
        "enc_html_decimal",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if self._is_escaped(payload):
            return payload
        return f" {payload.lstrip()}"

    @staticmethod
    def _is_escaped(payload: str) -> bool:
        return payload[:1] in {" ", "\t", "\n", "\r", "\f", "/"}

    def is_native(self, payload: str) -> bool:
        return self._is_escaped(payload)

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        if "<" in payload and not self._is_escaped(payload):
            return ContextIssue(
                "无引号属性值会在空格或 / 处结束；标签片段前需要先插入属性分隔符。",
                f" {payload}",
                "缺少分隔符",
            )
        return None
