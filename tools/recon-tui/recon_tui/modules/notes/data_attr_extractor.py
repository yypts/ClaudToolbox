"""data-* 与业务语义 aria-* 属性提取。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from ..helpers import parse_html
from .common import line_of, load_pattern_defs, location, normalize_space, redact_text

_BUSINESS_MEDIUM_RE = re.compile(r"(?i)(api|url|token|id|role|endpoint|action|config|admin|internal|user|auth|path|status)")
_ARIA_BUSINESS = {
    "aria-label",
    "aria-description",
    "aria-controls",
    "aria-owns",
    "aria-current",
    "aria-activedescendant",
    "aria-details",
    "aria-errormessage",
    "aria-labelledby",
    "aria-describedby",
    "aria-valuetext",
}


def _attr_line(html: str, attr: str, value: str) -> int:
    needle = f'{attr}="{value}"'
    idx = html.find(needle)
    if idx < 0:
        idx = html.find(attr)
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
        for item in parsed.get("data_attrs", []):
            attr = (item.get("attr") or "").strip().lower()
            value = (item.get("value") or "").strip()
            tag = (item.get("tag") or "").strip().lower()
            if not attr or not value:
                continue
            if attr.startswith("aria-") and attr not in _ARIA_BUSINESS:
                continue
            shown = sanitize_text(" ".join(redact_text(value, defs).split()), 300)
            confidence = "medium" if _BUSINESS_MEDIUM_RE.search(attr) else "low"
            loc = location(page_url, _attr_line(html, attr, value[:80]))
            content_key = f"data_attr:{tag}:{attr}:{normalize_space(shown)}"
            if (page_url, content_key) in seen:
                continue
            seen.add((page_url, content_key))
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="data_attr",
                    title=f"{attr}={shown[:160]}",
                    detail=f'标签 <{tag or "?"}> 的属性 {attr}="{sanitize_text(shown, 400)}"',
                    source_module="data_attr_extractor",
                    source_stage="notes",
                    confidence=confidence,
                    evidence=sanitize_text(f'<{tag} {attr}="{value}">', 500),
                    reproduce_cmd=f"curl -sS '{page_url}' | grep -o '{attr}=[^ >]*'",
                    tags=["notes", "data_attr", f"attr={attr[:80]}", f"tag={tag}"],
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
    ctx.log("info", f"data-*/aria-* 属性提取完成：{len(findings)} 条")
    return findings
