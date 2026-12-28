"""公共 DNS 反向解析（PTR）被动查询。"""
from __future__ import annotations

from ...core.context import ReconContext
from ...core.model import Finding


def run(ctx: ReconContext) -> list[Finding]:
    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    ctx.progress(f"PTR: 解析 {domain} 的 IP")
    ips = ctx.public_dns.resolve_ips(domain, allow_public=True)
    if not ips:
        ctx.log("info", "PTR: 未获取到目标域名 IP，跳过反查")
        return []
    findings: list[Finding] = []
    for ip in ips[:20]:
        if ctx.cancel_event.is_set():
            break
        ctx.progress(f"PTR: 反查 {ip}")
        ans = ctx.public_dns.ptr(ip)
        if ans.error:
            ctx.log("warning", f"PTR {ip} 查询失败: {ans.error}")
            continue
        for ptr in ans.records:
            ptr = ptr.rstrip(".")
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="dns_record",
                    title=f"PTR {ip}",
                    detail=f"{ip} → {ptr}（公共 DNS 反查）",
                    source_module="ptr_lookup",
                    source_stage="passive",
                    confidence="high",
                    evidence=f"PTR {ip} = {ptr}",
                    reproduce_cmd=f"dig -x {ip} +short",
                    tags=["ptr", "passive", "kind=ptr"],
                )
            )
    ctx.log("info", f"PTR 反查完成，得到 {len(findings)} 条记录")
    return findings
