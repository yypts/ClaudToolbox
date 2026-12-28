"""JS 注释、开发者标记与 console 调试残留提取（纯文本/正则，不执行 JS）。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from .common import (
    js_and_inline_sources,
    line_of,
    literal_sensitive_found,
    load_pattern_defs,
    location,
    normalize_space,
    redact_text,
)

# 单行注释排除 protocol 中的 //（前面是冒号）和转义斜杠；块注释优先匹配。
_COMMENT_RE = re.compile(
    r"(?P<block>/\*[\s\S]*?\*/)|(?P<line>(?<![:\\])//[^\n]*)",
)
_URL_COMMENT_RE = re.compile(r"^\s*https?://", re.IGNORECASE)


def _decorative(text: str) -> bool:
    return not re.sub(r"[\s=*#\-_/|.:]+", "", text or "")


def _comment_inner(raw: str) -> str:
    if raw.startswith("/*"):
        return raw[2:-2] if raw.endswith("*/") else raw[2:]
    return raw[2:]


def run(ctx: ReconContext) -> list[Finding]:
    marker_cfg = ctx.app_cfg.load_yaml_rule("dev_marker_patterns.yaml", {}) or {}
    markers = marker_cfg.get("markers", []) if isinstance(marker_cfg, dict) else []
    marker_words = [str(m) for m in markers] or ["TODO", "FIXME", "HACK", "XXX", "DEBUG", "NOTE", "BUG"]
    marker_rx = re.compile(r"\b(" + "|".join(re.escape(w) for w in marker_words) + r")\b", re.IGNORECASE)
    console_pattern = marker_cfg.get(
        "console_regex", r"console\s*\.\s*(log|debug|warn|error)\s*\(([^)\n]{0,240})\)"
    )
    try:
        console_rx = re.compile(str(console_pattern), re.IGNORECASE)
    except re.error:
        console_rx = re.compile(r"console\.(log|debug|warn|error)\s*\(([^)\n]{0,240})\)", re.IGNORECASE)
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    findings: list[Finding] = []
    seen_by_source: set[tuple[str, str]] = set()
    comment_count = 0
    console_count = 0
    for source_label, content in js_and_inline_sources(ctx):
        if ctx.cancel_event.is_set():
            break
        # ---- 注释
        for match in _COMMENT_RE.finditer(content):
            raw = match.group(0)
            inner = _comment_inner(raw)
            if len(inner) > 2000:
                continue
            if raw.startswith("//") and _URL_COMMENT_RE.match(inner):
                continue
            comment = inner.strip()
            if not comment or _decorative(comment):
                continue
            # 含凭据/敏感值的注释交由 unified sensitive matcher，默认脱敏。
            if literal_sensitive_found(defs, comment):
                comment_count += 1
                continue
            line = line_of(content, match.start())
            loc = location(source_label, line)
            normalized = normalize_space(comment)
            marker = marker_rx.search(comment)
            if marker:
                category = "dev_marker"
                confidence = "medium"
                title = f"开发者残留标记: {marker.group(1).upper()}"
                tags = ["notes", "js_comment", "dev_marker", f"marker={marker.group(1).upper()}"]
            else:
                category = "js_comment"
                confidence = "low"
                title = "JS 注释"
                tags = ["notes", "js_comment", "label=一般注释"]
            content_key = f"{category}:{normalized}"
            if (source_label, content_key) in seen_by_source:
                continue
            seen_by_source.add((source_label, content_key))
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category=category,
                    title=title,
                    detail=sanitize_text(comment, 2000),
                    source_module="js_comment_extractor",
                    source_stage="notes",
                    confidence=confidence,
                    evidence=sanitize_text(raw, 600),
                    reproduce_cmd=f"echo '在已下载 JS/内联脚本中搜索注释: {normalized[:80]}'",
                    tags=tags,
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
            comment_count += 1
        # ---- console.log 等调试输出
        for match in console_rx.finditer(content):
            method = (match.group(1) or "log").lower()
            args = (match.group(2) or "").strip()
            if not args:
                continue
            redacted_args = redact_text(args, defs)
            redacted_args = sanitize_text(" ".join(redacted_args.split()), 240)
            line = line_of(content, match.start())
            loc = location(source_label, line)
            content_key = f"dev_marker:console.{method}:{normalize_space(redacted_args)}"
            # 同一来源的相同 console 残留只生成一条。
            if (source_label, content_key) in seen_by_source:
                continue
            seen_by_source.add((source_label, content_key))
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="dev_marker",
                    title=f"调试输出残留: console.{method}",
                    detail=f"console.{method}({redacted_args})",
                    source_module="js_comment_extractor",
                    source_stage="notes",
                    confidence="low",
                    evidence=sanitize_text(match.group(0), 400),
                    reproduce_cmd="echo '在已下载 JS 中按 console.log 片段复核'",
                    tags=["notes", "dev_marker", f"marker=console.{method}", "console"],
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
            console_count += 1
    ctx.log("info", f"JS 注释/调试残留提取完成：注释 {comment_count} 条，console 残留 {console_count} 条，Finding {len(findings)} 条")
    return findings
