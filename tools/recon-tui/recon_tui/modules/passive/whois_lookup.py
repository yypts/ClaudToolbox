"""WHOIS 公开注册信息（通过 IANA 转介，纯 Python socket 实现位于 HttpClient）。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding
from ..helpers import truncate_mid

_FIELDS = [
    "Registrar",
    "Registrar WHOIS Server",
    "Creation Date",
    "Created",
    "Updated Date",
    "Registry Expiry Date",
    "Expiration Date",
    "Registrar Registration Expiration Date",
    "Name Server",
    "Domain Status",
    "Registrant Organization",
    "Registrant Country",
]

_DATE_RE = re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}T?[\d:.]*Z?\b")
_NS_RE = re.compile(r"(?i)^\s*Name Server:\s*(.+?)\s*$")


def _parse_whois(raw: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    nameservers: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("%", "#", ">>>")):
            continue
        m = _NS_RE.match(stripped)
        if m:
            val = m.group(1).strip().lower().rstrip(".")
            if val and val not in nameservers:
                nameservers.append(val)
            continue
        for label in _FIELDS:
            if stripped.lower().startswith(label.lower() + ":"):
                value = stripped.split(":", 1)[1].strip()
                if not value:
                    break
                if label == "Name Server":
                    continue
                key = "Registrar" if label.startswith("Registrar") and "WHOIS" not in label and "Expiration" not in label else label
                values = found.setdefault(key, [])
                if value not in values:
                    values.append(value)
                break
    if nameservers:
        found["Name Server"] = nameservers
    return found


def run(ctx: ReconContext) -> list[Finding]:
    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    ctx.progress(f"WHOIS: 查询 {domain}")
    result = ctx.public_http.whois(domain)
    if result.error or not result.raw.strip():
        ctx.log("warning", f"WHOIS 查询失败: {result.error or '空响应'}")
        return []
    ctx.raw(f"WHOIS 原始响应 ({result.server})", truncate_mid(result.raw, 16000))
    fields = _parse_whois(result.raw)
    if not fields:
        ctx.log("warning", "WHOIS 响应未解析出常见字段")
        return []
    summary_parts = []
    for key in (
        "Registrar",
        "Creation Date",
        "Created",
        "Updated Date",
        "Registry Expiry Date",
        "Expiration Date",
        "Name Server",
        "Domain Status",
    ):
        if key in fields:
            values = fields[key]
            summary_parts.append(f"{key}: {', '.join(values[:8])}")
    detail = "；".join(summary_parts) if summary_parts else "WHOIS 响应已获取但未识别到常见字段"
    evidence = {k: v[:6] for k, v in fields.items() if k in {"Registrar", "Creation Date", "Updated Date", "Registry Expiry Date", "Name Server"}}
    ctx.log("info", f"WHOIS 查询完成，字段 {len(fields)} 个")
    return [
        Finding.create(
            target_id=ctx.target.id,
            category="whois",
            title=f"WHOIS: {domain}",
            detail=detail,
            source_module="whois_lookup",
            source_stage="passive",
            confidence="medium",
            evidence=str(evidence)[:1200],
            reproduce_cmd=f"whois {domain}",
            tags=["whois", "passive", f"server={result.server}"],
        )
    ]
