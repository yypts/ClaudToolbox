"""证书透明度日志（crt.sh）被动查询。不直接请求目标。"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from ...core.context import ReconContext
from ...core.model import Finding
from ..helpers import truncate_mid

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


def run(ctx: ReconContext) -> list[Finding]:
    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    ctx.progress(f"crt.sh: 查询 {domain}")
    resp = ctx.public_http.request(url, method="GET", body_limit=2_000_000)
    if resp.error or resp.status != 200:
        ctx.log("warning", f"crt.sh 查询失败: {resp.error or 'HTTP ' + str(resp.status)}")
        return []
    try:
        text = resp.text()
        data = json.loads(text)
    except (ValueError, json.JSONDecodeError) as exc:
        ctx.log("warning", f"crt.sh 返回无法解析为 JSON: {exc}")
        ctx.raw("crt.sh 原始响应", truncate_mid(resp.text(), 16000))
        return []
    if not isinstance(data, list):
        ctx.log("warning", "crt.sh 返回结构异常")
        return []
    ctx.raw("crt.sh JSON 响应", truncate_mid(text, 32000))

    findings: list[Finding] = []
    seen: set[str] = set()
    skipped_out_of_scope = 0
    for row in data:
        if not isinstance(row, dict):
            continue
        names = str(row.get("name_value") or "") + "\n" + str(row.get("common_name") or "")
        for raw_name in names.splitlines():
            name = raw_name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or name in seen or not _DOMAIN_RE.match(name):
                continue
            if not (name == domain or name.endswith("." + domain)):
                continue
            if not ctx.scope.check_host(name, record=False).allowed:
                skipped_out_of_scope += 1
                continue
            seen.add(name)
            issuer = str(row.get("issuer_name") or "")
            issuer_cn_match = re.search(r"CN=([^,\n]+)", issuer)
            issuer_label = issuer_cn_match.group(1).strip() if issuer_cn_match else issuer[:120]
            detail = "来自 CT 日志"
            if issuer_label:
                detail += f"；签发者: {issuer_label}"
            if row.get("not_before"):
                detail += f"；生效: {row.get('not_before')}"
            if row.get("not_after"):
                detail += f"；到期: {row.get('not_after')}"
            f = Finding.create(
                target_id=ctx.target.id,
                category="domain",
                title=name,
                detail=detail,
                source_module="crtsh",
                source_stage="passive",
                confidence="high",
                evidence=f"crt.sh name_value={name}; issuer={issuer_label}"[:600],
                reproduce_cmd=f"curl -s 'https://crt.sh/?q=%25.{domain}&output=json'",
                tags=["ct", "crt.sh", "source=CT日志"],
            )
            findings.append(f)
    ctx.log("info", f"crt.sh 提取 {len(findings)} 个域名" + (f"，跳过 {skipped_out_of_scope} 个范围外名称" if skipped_out_of_scope else ""))
    return findings
