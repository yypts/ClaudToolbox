"""Wayback Machine CDX 历史 URL 被动查询。"""
from __future__ import annotations

import json

from ...core.context import ReconContext
from ...core.model import Finding
from ..helpers import truncate_mid


def run(ctx: ReconContext) -> list[Finding]:
    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={domain}/*&output=json&fl=original,timestamp,statuscode,mimetype"
        "&filter=statuscode:200&collapse=urlkey&limit=1000"
    )
    ctx.progress(f"Wayback: 查询 {domain} 历史 URL")
    resp = ctx.public_http.request(url, method="GET", body_limit=4_000_000)
    if resp.error or resp.status != 200:
        ctx.log("warning", f"Wayback 查询失败: {resp.error or 'HTTP ' + str(resp.status)}")
        return []
    text = resp.text()
    try:
        rows = json.loads(text)
    except (ValueError, json.JSONDecodeError) as exc:
        ctx.log("warning", f"Wayback 返回无法解析为 JSON: {exc}")
        ctx.raw("Wayback 原始响应", truncate_mid(text, 16000))
        return []
    if not isinstance(rows, list) or not rows:
        ctx.log("info", "Wayback 无历史 URL 返回")
        return []
    ctx.raw("Wayback CDX JSON", truncate_mid(text, 32000))
    header = rows[0] if isinstance(rows[0], list) else []
    body = rows[1:] if header else rows
    findings: list[Finding] = []
    seen: set[str] = set()
    skipped = 0
    for row in body:
        if not isinstance(row, list) or not row:
            continue
        original = str(row[0] or "").strip()
        if not original or original in seen:
            continue
        if not original.lower().startswith(("http://", "https://")):
            continue
        if not ctx.scope.check(original, record=False).allowed:
            skipped += 1
            continue
        seen.add(original)
        timestamp = str(row[1]) if len(row) > 1 else ""
        status = str(row[2]) if len(row) > 2 else ""
        mime = str(row[3]) if len(row) > 3 else ""
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="url",
                title=original,
                detail=f"来自 Wayback Machine；时间戳: {timestamp or '-'}；历史状态码: {status or '-'}；类型: {mime or '-'}",
                source_module="wayback",
                source_stage="passive",
                confidence="medium",
                evidence=f"CDX original={original}; timestamp={timestamp}; statuscode={status}; mimetype={mime}"[:800],
                reproduce_cmd=f"curl -s 'https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&fl=original,timestamp,statuscode&limit=10'",
                tags=["wayback", "kind=wayback", f"status={status or '-'}"],
            )
        )
        if len(findings) >= 1000:
            break
    ctx.log("info", f"Wayback 提取 {len(findings)} 个历史 URL" + (f"，跳过 {skipped} 个范围外 URL" if skipped else ""))
    return findings
