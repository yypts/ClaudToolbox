"""JSON value / JSON API context."""

from __future__ import annotations

import json

from .base import ContextIssue, ContextProfile


class JsonValueContext(ContextProfile):
    id = "json_value"
    name = "JSON 值"
    short_name = "JSON 值"
    category = "JSON"
    description = "payload 位于 JSON 字符串值或 JSON 请求体中。"
    probe_skeleton = '"{MARKER}"'
    close_method = "用引号包裹并转义 JSON 特殊字符；或闭合字符串后插入新字段。"
    recommended_encoding = "JSON 转义（\\\" \\\\ \\uXXXX）；必要时叠加 HTML 实体。"
    pitfalls = "JSON 解析失败会让请求在到达 sink 前被拒；注意 Content-Type 与重复键差异。"
    escape_label = "JSON 字符串骨架"
    recommended_techniques = (
        "enc_url_single",
        "enc_js_unicode",
        "enc_html_decimal",
        "enc_backslash_hex",
    )

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.strip()
        if stripped.startswith('"') and stripped.endswith('"'):
            try:
                json.loads(stripped)
                return payload
            except Exception:
                pass
        if stripped.startswith(("{", "[")):
            try:
                json.loads(stripped)
                return payload
            except Exception:
                pass
        return json.dumps(payload, ensure_ascii=False)

    def is_native(self, payload: str) -> bool:
        return self._adapt(payload, "{MARKER}") == payload

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.strip()
        if "<" in stripped and not stripped.startswith('"'):
            return ContextIssue(
                "JSON 值中的裸标签片段会破坏 JSON 结构；需要作为字符串值并转义。",
                json.dumps(payload, ensure_ascii=False),
                "JSON 未加引号",
            )
        return None
