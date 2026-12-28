"""amass 子域名枚举适配器。"""
from __future__ import annotations

from typing import Any

from ..core.model import Finding
from .base import AdapterCommand, AdapterRequest, ReconAdapter, iter_json_lines


class AmassAdapter(ReconAdapter):
    id = "amass"
    name = "amass"
    binary = "amass"
    install_hint = "安装 OWASP Amass 并加入 PATH，或配置 tool_paths.amass。"
    stage = "dns_enum"
    requires_authorized = True
    description = "子域名枚举增强（amass enum -d <domain> -json <file>）"
    output_suffix = ".jsonl"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        domain = self.domain(request)
        cmd = [binary, "enum", "-d", domain, "-json", str(request.output_path), "-silent"]
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=1,
            timeout_seconds=600.0,
        )

    def parse(self, stdout, stderr, *, output_text=None, target=None, scope=None) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        target_id = target.id if target is not None else ""
        combined = (output_text or "") + "\n" + (stdout or "")
        for item in iter_json_lines(combined):
            host = str(item.get("name") or item.get("host") or item.get("domain") or "").strip().lower().rstrip(".")
            if not host or "." not in host or host in seen:
                continue
            if any(ch in host for ch in " /\\:@"):
                continue
            if scope is not None and not scope.check_host(host, record=True, url_hint=f"dns://{host}").allowed:
                continue
            seen.add(host)
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="domain",
                    title=host,
                    detail="来自 amass 子域名枚举（外部工具增强）",
                    source_module="amass",
                    source_stage="dns_enum",
                    confidence="high",
                    evidence=f"amass name={host}" + (f"; source={item.get('source')}" if item.get("source") else ""),
                    reproduce_cmd=f"amass enum -d {target.primary_domain if target else '<domain>'} -json amass.json",
                    tags=["amass", "source=外部工具", "kind=external"],
                    severity="info",
                )
            )
        return findings
