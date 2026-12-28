"""Inline event-handler attribute value context."""

from __future__ import annotations

import html
import re

from .base import ContextIssue, ContextProfile

_EVENT_ASSIGNMENT = re.compile(r"^\s*on[a-z][a-z0-9_:-]*\s*=", re.I)


class EventHandlerContext(ContextProfile):
    id = "event_handler_attr"
    name = "事件处理器属性值"
    short_name = "事件属性值"
    category = "DOM"
    description = "payload 位于 onclick/onerror/onload 等事件处理器的属性值内。"
    probe_skeleton = "{EVENT}={MARKER}"
    close_method = "闭合事件属性引号并放入可执行 JS 表达式；或用事件名=值形式追加。"
    recommended_encoding = "按属性引号类型编码；JS 字符串/括号受限时用反引号或模板占位。"
    pitfalls = "事件处理器属性值按 JS 解析；HTML 标签不会执行，需先闭合属性引号并注入新标签/事件。"
    escape_label = "事件处理器赋值骨架"
    recommended_techniques = (
        "enc_html_decimal",
        "enc_mixed_case_event",
        "enc_backtick_call",
        "enc_space_slash",
        "tag_self_closing",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if _EVENT_ASSIGNMENT.match(payload) or payload.lstrip().startswith("<"):
            return payload
        return f'onmouseover="{html.escape(payload, quote=True)}"'

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        if "<" in payload and not payload.lstrip().startswith("on"):
            return ContextIssue(
                "事件处理器属性值是 JS 上下文，HTML 标签不能直接执行；需要先闭合属性再注入载体。",
                'onmouseover="{JSCode}"',
                "事件处理器内标签",
            )
        return None
