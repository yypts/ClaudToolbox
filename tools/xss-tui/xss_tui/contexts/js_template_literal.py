"""JavaScript template literal context."""

from __future__ import annotations

from .base import ContextIssue, ContextProfile


class JsTemplateLiteralContext(ContextProfile):
    id = "js_template_literal"
    name = "JS 模板字面量"
    short_name = "模板字面量"
    category = "JavaScript"
    description = "payload 位于反引号模板字面量内，可通过 ${...} 插值执行表达式。"
    probe_skeleton = "${MARKER}"
    close_method = "用 ${...} 在模板字面量内插值；或先闭合反引号。"
    recommended_encoding = "模板插值、反引号标签调用、eval 占位（仅知识提示）。"
    pitfalls = "模板字面量内 $ 与反引号需要转义；插值内再嵌套反引号要留意配对。"
    escape_label = "模板字面量插值骨架"
    recommended_techniques = (
        "enc_js_template_literal",
        "enc_backtick_call",
        "enc_paren_template",
        "enc_js_unicode",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        if self._is_escaped(payload):
            return payload
        return f"${{{payload}}}"

    @staticmethod
    def _is_escaped(payload: str) -> bool:
        return payload.lstrip().startswith("${")

    def is_native(self, payload: str) -> bool:
        return self._is_escaped(payload)

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        if "<" in payload and not self._is_escaped(payload):
            return ContextIssue(
                "HTML 标签片段位于 JS 模板字面量中；需用 ${...} 作为表达式插值，或先闭合反引号。",
                f"${{{payload}}}",
                "模板字面量未插值",
            )
        return None
