"""URL-bearing attribute context (href / src / action)."""

from __future__ import annotations

import re

from .base import ContextIssue, ContextProfile

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


class UrlAttributeContext(ContextProfile):
    id = "url_attribute"
    name = "URL 属性（href/src）"
    short_name = "URL 属性"
    category = "URL"
    description = "payload 位于 href、src、action 等 URL 属性值中。"
    probe_skeleton = "javascript:{MARKER}"
    close_method = "闭合属性值后，以 javascript: / data: 等协议载体作为 URL。"
    recommended_encoding = "协议关键字可用 HTML 实体/大小写混合；参数值叠加 URL 编码。"
    pitfalls = "浏览器会 trim/解码 URL 中的控制字符；CSP 与 sandbox 可能阻断协议。"
    escape_label = "URL 协议载体骨架"
    recommended_techniques = (
        "proto_javascript_prefix",
        "enc_mixed_case_protocol",
        "enc_url_single",
        "enc_url_javascript_colon",
        "tag_iframe_srcdoc",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.lstrip()
        if _SCHEME.match(stripped) or stripped.startswith("//"):
            return payload
        return f"javascript:{payload}"

    def is_native(self, payload: str) -> bool:
        stripped = payload.lstrip()
        return bool(_SCHEME.match(stripped) or stripped.startswith("//"))

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        if "<" in payload:
            return ContextIssue(
                "URL 属性中不能直接解析 HTML 标签；需要协议载体或闭合属性后再注入标签。",
                "javascript:{JSCode}",
                "URL 属性内标签",
            )
        return None
