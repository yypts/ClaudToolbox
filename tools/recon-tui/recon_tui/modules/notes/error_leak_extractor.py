"""错误页泄露提取：仅分析已返回的 4xx/5xx 响应片段，不主动触发错误。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from .common import (
    line_of,
    load_pattern_defs,
    location,
    redact_snippet,
)


def run(ctx: ReconContext) -> list[Finding]:
    data = ctx.app_cfg.load_yaml_rule("error_signatures.yaml", {}) or {}
    types = data.get("types", []) if isinstance(data, dict) else []
    compiled = []
    for item in types:
        if not isinstance(item, dict) or not item.get("regex"):
            continue
        try:
            compiled.append((item, re.compile(str(item["regex"]), re.IGNORECASE)))
        except re.error:
            continue
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    findings: list[Finding] = []
    for page in ctx.data.get("pages", []):
        if ctx.cancel_event.is_set():
            break
        status = int(page.get("status") or 0)
        if status < 400:
            continue
        html = page.get("html") or ""
        if not html:
            continue
        # http_probe 已把错误页裁剪到 8KB；这里再做一次防御性限制。
        html = html[:8192]
        page_url = str(page.get("final_url") or page.get("url") or "")
        for item, rx in compiled:
            match = rx.search(html)
            if not match:
                continue
            error_type = str(item.get("id") or "error")
            label = str(item.get("label") or error_type)
            cfg_severity = str(item.get("severity") or "medium")
            severity = "high" if cfg_severity == "high" else "medium"
            line = line_of(html, match.start())
            snippet = redact_snippet(html, defs, match.start(), match.end(), context=80, limit=260)
            # 只保存匹配片段，绝不保存完整错误页或完整响应体。
            title = f"错误页泄露: {label}"
            detail = (
                f"HTTP {status} 错误页命中错误特征「{label}」；仅保留匹配片段（已脱敏），"
                "未保存完整错误页，也未主动触发错误。"
            )
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="error_leak",
                    title=title,
                    detail=detail,
                    source_module="error_leak_extractor",
                    source_stage="notes",
                    confidence="high",
                    evidence=snippet,
                    reproduce_cmd=f"curl -sS -i '{page_url}'  # 仅复核已存在的错误页；工具不会主动触发错误",
                    tags=["error_leak", "notes", f"error_type={error_type}", f"status={status}", f"label={label}"],
                    content_key=f"error_leak:{error_type}",
                    locations=[location(page_url, line)],
                    occurrences=1,
                    severity=severity,
                )
            )
    ctx.log("info", f"错误页泄露提取完成：{len(findings)} 条（仅分析已返回响应）")
    return findings
