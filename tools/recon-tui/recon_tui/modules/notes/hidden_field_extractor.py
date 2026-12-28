"""隐藏表单字段提取：敏感值在 detail 中脱敏。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from ...report.redact import redact_value
from ..helpers import parse_html
from .common import line_of, literal_sensitive_found, load_pattern_defs, location, normalize_space

_SENSITIVE_NAME_RE = re.compile(r"(?i)(token|csrf|secret|key|passw|auth|session|nonce|otp|code|signature|credential)")


def _input_line(html: str, name: str) -> int:
    idx = html.find(f'name="{name}"')
    if idx < 0:
        idx = html.find(f"name='{name}'")
    if idx < 0:
        idx = html.find(name)
    return line_of(html, max(0, idx))


def run(ctx: ReconContext) -> list[Finding]:
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for page in ctx.data.get("pages", []):
        if ctx.cancel_event.is_set():
            break
        page_url = str(page.get("final_url") or page.get("url") or "")
        html = page.get("html") or ""
        if not html:
            continue
        try:
            parsed = parse_html(html)
        except Exception:
            continue
        for inp in parsed.get("inputs", []):
            if (inp.get("type") or "").strip().lower() != "hidden":
                continue
            name = (inp.get("name") or inp.get("id") or "(未命名字段)").strip()
            value = inp.get("value") or ""
            if not value and not name:
                continue
            sensitive = bool(_SENSITIVE_NAME_RE.search(name)) or literal_sensitive_found(defs, value)
            full_value = None
            if sensitive:
                # 先按密钥/PII 模式脱敏；再按字段名语义用 keep4 脱敏。
                from .common import redact_text

                shown = redact_text(value, defs) if value else ""
                if shown == value and value:
                    shown = redact_value(value, "keep4")
                if not shown and value:
                    shown = "****"
                full_value = value or None
                confidence = "medium"
            else:
                # 非敏感字段也只展示摘要，不展示过长值。
                shown = sanitize_text(" ".join(value.split()), 80)
                if len(value) > 80:
                    shown += f"…（共 {len(value)} 字符）"
                confidence = "low"
            loc = location(page_url, _input_line(html, name))
            content_key = f"hidden_field:{name.lower()}:{normalize_space(shown)}"
            if (page_url, content_key) in seen:
                continue
            seen.add((page_url, content_key))
            detail = f'input type="hidden" name="{name}" value="{sanitize_text(shown, 300)}"'
            tags = ["notes", "hidden_field", f"field={name[:80]}"]
            if sensitive:
                tags += ["sensitive=1", "redacted=1"]
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="hidden_field",
                    title=f"隐藏字段: {name[:120]}",
                    detail=detail,
                    source_module="hidden_field_extractor",
                    source_stage="notes",
                    confidence=confidence,
                    evidence=f'<input type="hidden" name="{sanitize_text(name, 120)}" value="{sanitize_text(shown, 200)}">',
                    reproduce_cmd=f"curl -sS '{page_url}' | grep -i 'type=[\"\\']hidden'",
                    tags=tags,
                    content_key=content_key,
                    full_value=full_value,
                    locations=[loc],
                    occurrences=1,
                    severity="low" if sensitive else "info",
                )
            )
    ctx.log("info", f"隐藏字段提取完成：{len(findings)} 条")
    return findings
