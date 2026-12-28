"""HTML 注释提取与分类。只消费已下载 HTML，不新增请求。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from ..helpers import parse_html  # noqa: F401
from .common import (
    aggregate_trailer,
    iter_html_sources,
    line_of,
    literal_sensitive_found,
    load_pattern_defs,
    location,
    normalize_space,
)

_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MARKER_RE = re.compile(r"\b(TODO|FIXME|HACK|XXX|DEBUG)\b", re.IGNORECASE)


def _decorative(text: str) -> bool:
    return not re.sub(r"[\s=*#\-_/|.:]+", "", text or "")


def run(ctx: ReconContext) -> list[Finding]:
    data = ctx.app_cfg.load_yaml_rule("comment_patterns.yaml", {}) or {}
    rules = data.get("rules", []) if isinstance(data, dict) else []
    compiled_rules = []
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("regex"):
            continue
        try:
            compiled_rules.append((rule, re.compile(str(rule["regex"]), re.IGNORECASE)))
        except re.error:
            continue
    sensitive_defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    findings: list[Finding] = []
    seen_by_source: set[tuple[str, str]] = set()
    total = 0
    for page_url, html in iter_html_sources(ctx):
        if ctx.cancel_event.is_set():
            break
        for match in _COMMENT_RE.finditer(html):
            inner = match.group(1)
            if len(inner) > 2000:
                continue
            content = inner.strip()
            if not content or _decorative(content):
                total += 1
                continue
            # 含密钥/PII 形态的注释由 sensitive_pattern_matcher 统一处理（默认脱敏）。
            if literal_sensitive_found(sensitive_defs, content):
                total += 1
                continue
            line = line_of(html, match.start())
            loc = location(page_url, line)
            chosen = None
            label = "一般注释"
            confidence = "low"
            for rule, rx in compiled_rules:
                if rule.get("type") == "sensitive_pattern":
                    # 开发者身份/IM 由统一敏感模式匹配或显式跳过，避免重复。
                    if rx.search(content):
                        chosen = None
                        label = "开发者身份线索"
                        break
                    continue
                if rx.search(content):
                    chosen = rule
                    label = str(rule.get("label") or label)
                    confidence = str(rule.get("confidence") or "low")
                    break
            if chosen is None:
                if label == "开发者身份线索":
                    total += 1
                    continue
                # 没有规则命中时回退为低置信度 page_comment。
                category = "page_comment"
                title = "HTML 注释: 一般注释"
            else:
                category = str(chosen.get("type") or "page_comment")
                if category == "dev_marker":
                    marker = _MARKER_RE.search(content)
                    marker_name = marker.group(1).upper() if marker else "DEBUG"
                    title = f"开发者残留标记: {marker_name}"
                else:
                    title = f"HTML 注释: {label}"
            normalized = normalize_space(content)
            if not normalized:
                continue
            content_key = f"{category}:{normalized}"
            if (page_url, content_key) in seen_by_source:
                continue
            seen_by_source.add((page_url, content_key))
            tags = ["notes", "html_comment", f"label={label}"]
            if category == "dev_marker":
                marker = _MARKER_RE.search(content)
                tags.append(f"marker={(marker.group(1).upper() if marker else 'DEBUG')}")
            finding = Finding.create(
                target_id=ctx.target.id,
                category=category,
                title=title,
                detail=sanitize_text(content, 2000),
                source_module="html_comment_extractor",
                source_stage="notes",
                confidence=confidence,
                evidence=sanitize_text(match.group(0), 600),
                reproduce_cmd=f"curl -sS '{page_url}' | grep -n '<!--'  # 备注类 Finding 的复核骨架",
                tags=tags,
                content_key=content_key,
                locations=[loc],
                occurrences=1,
                severity="info",
            )
            findings.append(finding)
            total += 1
    ctx.log("info", f"HTML 注释提取完成：扫描 {total} 条，生成 {len(findings)} 条 Finding")
    return findings
