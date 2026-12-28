"""CSS value context."""

from __future__ import annotations

from .base import ContextIssue, ContextProfile

_CSS_PREFIXES = (
    "background",
    "color",
    "width",
    "height",
    "margin",
    "padding",
    "font",
    "border",
    "content",
    "expression(",
    "url(",
)


class CssValueContext(ContextProfile):
    id = "css_value"
    name = "CSS 值"
    short_name = "CSS 值"
    category = "CSS"
    description = "payload 落在 style 属性、style 标签或 CSS 自定义属性值中。"
    probe_skeleton = "{MARKER}"
    probe_alt = "expression({MARKER})"
    close_method = "闭合字符串/声明后使用 url()、@import 或历史 expression()。"
    recommended_encoding = "CSS 转义（\\3c 等）、URL 编码；旧 IE expression() 仅知识提示。"
    pitfalls = "现代浏览器基本禁用 javascript: URL 在 CSS 中执行；先闭合 style 标签可能更直接。"
    escape_label = "CSS 值骨架"
    recommended_techniques = (
        "enc_css_escape",
        "enc_url_single",
        "enc_backslash_hex",
        "tag_style_import",
        "enc_space_comment",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.lstrip().lower()
        if stripped.startswith(_CSS_PREFIXES) or ";" in payload or "{" in payload:
            return payload
        return f'background-image:url("{payload}")'

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.lstrip()
        lowered = stripped.lower()
        if "<" in stripped or lowered.startswith("javascript:"):
            return ContextIssue(
                "当前为 CSS 值上下文：HTML 标签或裸协议不能直接执行；需要 CSS 语法骨架或先闭合 style 标签。"
                " expression() 仅旧 IE 知识提示。",
                f'background-image:url("{payload}")',
                "CSS 语法不匹配",
            )
        return None
