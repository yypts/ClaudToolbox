"""DOM sink context (innerHTML and friends)."""

from __future__ import annotations

import html
import re

from .base import ContextIssue, ContextProfile

_SCHEME = re.compile(r"^(?:javascript|data|vbscript):", re.I)
_SINK_HINT = re.compile(r"(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\s*(?:\(|\+=|=)", re.I)


class DomSinkContext(ContextProfile):
    id = "dom_sink"
    name = "DOM sink（innerHTML 等）"
    short_name = "DOM sink"
    category = "DOM"
    description = "payload 最终进入 innerHTML、outerHTML、insertAdjacentHTML 等 DOM sink。"
    probe_skeleton = 'innerHTML = "{MARKER}"'
    close_method = "按 sink 的参数形态闭合字符串/模板；HTML sink 中 <script> 通常不执行。"
    recommended_encoding = "结合 sink 类型的编码；事件载体与 mXSS 解析差异优先。"
    pitfalls = "innerHTML 赋值的 <script> 不执行；需事件载体或能再次解析的 sink；注意框架自动转义。"
    escape_label = "DOM sink 赋值骨架"
    recommended_techniques = (
        "tag_details_ontoggle",
        "tag_non_script_img",
        "enc_html_decimal",
        "mxss_noscript_breakout",
        "enc_space_slash",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if _SINK_HINT.search(payload) or payload.lstrip().startswith("<") or "=" in payload:
            return payload
        return f'innerHTML = "{html.escape(payload, quote=True)}"'

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        if _SCHEME.match(stripped):
            return ContextIssue(
                "将裸 javascript: 字符串交给 HTML sink 不会执行；需要 HTML 事件载体或可执行 sink。",
                "<img src=x onerror=\"{JSCode}\">",
                "DOM sink 裸协议",
            )
        return None
