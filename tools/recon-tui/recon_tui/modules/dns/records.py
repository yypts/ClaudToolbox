"""DNS 记录查询：A/AAAA/CNAME/MX/NS/TXT/SOA/CAA。"""
from __future__ import annotations

import dns.rcode

from ...core.context import ReconContext
from ...core.model import Finding

_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")


def _values(ans) -> list[str]:
    merged = list(ans.records) + list(ans.cnames)
    return list(dict.fromkeys(v for v in merged if v))


def run(ctx: ReconContext) -> list[Finding]:
    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    findings: list[Finding] = []
    cname_map = ctx.data.setdefault("cname_map", {})
    for rdtype in _RECORD_TYPES:
        if ctx.cancel_event.is_set():
            break
        ctx.progress(f"DNS 记录: {rdtype} {domain}")
        ans = ctx.dns.resolve(domain, rdtype)
        if ans.error:
            ctx.log("warning", f"DNS {rdtype} {domain} 查询失败: {ans.error}")
            continue
        values = _values(ans)
        if not values:
            rcode_text = ans.status if hasattr(ans, "status") else str(ans.rcode)
            if rdtype in {"MX", "NS", "TXT", "SOA", "CAA"}:
                ctx.log("info", f"DNS {rdtype} {domain}: 无记录（{rcode_text}）")
            continue
        detail = f"{rdtype} {domain} = {', '.join(values)}"
        if ans.ttl:
            detail += f"；TTL={ans.ttl}"
        tags = [f"rrtype={rdtype}", "kind=dns_record"]
        if rdtype == "CNAME":
            for cname in values:
                tags.append(f"cname={cname.lower().rstrip('.')}")
            cname_map[domain] = [v.lower().rstrip(".") for v in values if v]
        if rdtype == "A":
            for ip in values:
                tags.append(f"ip={ip}")
        if rdtype in {"NS", "MX"}:
            for v in values:
                tags.append(f"target={v.lower()}")
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="dns_record",
                title=f"{rdtype} {domain}",
                detail=detail,
                source_module="dns_records",
                source_stage="dns_enum",
                confidence="high",
                evidence=detail,
                reproduce_cmd=f"dig {domain} {rdtype} +short",
                tags=tags,
            )
        )
        ctx.raw(
            f"DNS {rdtype} {domain}",
            "\n".join(f"{rdtype} {domain} {v}" for v in values) + (f"\nTTL={ans.ttl}" if ans.ttl else ""),
        )
    ctx.log("info", f"DNS 记录查询完成，生成 {len(findings)} 条 Finding")
    return findings
