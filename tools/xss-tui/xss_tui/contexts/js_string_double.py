"""Double-quoted JavaScript string literal context."""

from __future__ import annotations

from .base import ContextIssue, ContextProfile


class JsStringDoubleContext(ContextProfile):
    id = "js_string_double"
    name = "JS 字符串（双引号）"
    short_name = "JS 双引号"
    category = "JavaScript"
    description = "payload 落在脚本的双引号字符串字面量中。"
    probe_skeleton = '";{MARKER}//'
    close_method = '用 "; 闭合字符串与语句，行尾用 // 吞掉剩余引号。'
    recommended_encoding = "JS Unicode/十六进制转义、模板字面量、反引号调用。"
    pitfalls = "HTML 标签在 JS 字符串内只是字符；注意转义反斜杠与引号。"
    escape_label = "JS 双引号字符串逃逸骨架"
    recommended_techniques = (
        "enc_js_unicode",
        "enc_js_hex",
        "enc_backtick_call",
        "enc_js_template_literal",
        "enc_paren_template",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if self._is_escaped(payload):
            return payload
        return f'";{payload}//'

    @staticmethod
    def _is_escaped(payload: str) -> bool:
        return payload.lstrip().startswith('";')

    def is_native(self, payload: str) -> bool:
        return self._is_escaped(payload)

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        if "<" in payload and not self._is_escaped(payload):
            return ContextIssue(
                "HTML 标签片段位于双引号 JS 字符串内，无法直接解析为标签；需要先闭合字符串。",
                f'";{payload}//',
                "JS 字符串未闭合",
            )
        return None
