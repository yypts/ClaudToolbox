"""敏感模式统一匹配：密钥、邮箱、内网信息、手机号、身份证形态等。

匹配结果默认脱敏；完整值只保存在内存 Finding.full_value 中，需用户二次确认才显示。
同一模式在同一文件/页面多次出现只生成一条 Finding，记录次数与首次位置。
"""
from __future__ import annotations

import hashlib
import re

from ...core.context import ReconContext
from ...core.model import Finding
from ...report.redact import redact_value
from .common import (
    iter_html_sources,
    iter_js_sources,
    line_of,
    load_pattern_defs,
    location,
    match_value,
    redact_snippet,
)


def run(ctx: ReconContext) -> list[Finding]:
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    if not defs:
        ctx.log("warning", "敏感模式规则为空或无法加载")
        return []
    findings: list[Finding] = []
    sources = list(iter_html_sources(ctx)) + list(iter_js_sources(ctx))
    for source_label, content in sources:
        if ctx.cancel_event.is_set():
            break
        if not content:
            continue
        seen_values: set[str] = set()
        for pat in defs:
            first_match = None
            first_value = ""
            count = 0
            for match in pat.regex.finditer(content):
                value = match_value(match, pat.group)
                if not value or len(value) < 4:
                    continue
                count += 1
                if first_match is None:
                    first_match = match
                    first_value = value
            if first_match is None:
                continue
            # 多个模式命中同一值时只保留先加载（更具体）的那条。
            if first_value in seen_values:
                continue
            seen_values.add(first_value)
            redacted = redact_value(first_value, pat.redaction)
            if pat.redaction in {"private_key", "private_key_block"}:
                # 私钥块仅记录出现，不保存任何内容。
                full_value = None
                detail = f"模式类型: {pat.name}；值: [私钥块内容已省略，仅记录出现]"
                severity = "high"
            else:
                full_value = first_value
                detail = f"模式类型: {pat.name}；脱敏值: {redacted}"
                severity = "high" if pat.severity == "high" else ("medium" if pat.severity == "medium" else "low")
            first_line = line_of(content, first_match.start())
            loc = location(source_label, first_line)
            snippet = redact_snippet(
                content,
                defs,
                first_match.start(),
                first_match.end(),
                context=60,
                limit=260,
            )
            digest = hashlib.sha256(first_value.encode("utf-8", errors="replace")).hexdigest()[:16]
            content_key = f"sensitive_pattern:{pat.namespace}:{pat.id}:{digest}"
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="sensitive_pattern",
                    title=f"敏感模式: {pat.name}",
                    detail=detail,
                    source_module="sensitive_pattern_matcher",
                    source_stage="notes",
                    confidence=pat.confidence,
                    evidence=snippet,
                    reproduce_cmd=f"echo '在已下载 HTML/JS 中按模式 {pat.name} 复核（值已脱敏）'",
                    tags=[
                        "sensitive_pattern",
                        "notes",
                        "redacted=1",
                        f"pattern={pat.namespace}:{pat.id}",
                        f"occurrences={count}",
                    ],
                    content_key=content_key,
                    full_value=full_value,
                    locations=[loc],
                    occurrences=count,
                    severity=severity,
                )
            )
    ctx.log("info", f"敏感模式匹配完成：{len(findings)} 条 Finding（全部默认脱敏，未验证有效性）")
    return findings
