"""wafw00f WAF 识别适配器。"""
from __future__ import annotations

import json
from typing import Any

from ..core.model import Finding
from .base import AdapterCommand, AdapterParseError, AdapterRequest, ReconAdapter


class Wafw00fAdapter(ReconAdapter):
    id = "wafw00f"
    name = "wafw00f"
    binary = "wafw00f"
    install_hint = "安装 wafw00f 并加入 PATH，或配置 tool_paths.wafw00f。"
    stage = "fingerprint"
    requires_authorized = True
    description = "WAF 识别增强（wafw00f -o <file> -f json）"
    output_suffix = ".json"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        cmd = [binary, "-a", "-o", str(request.output_path), "-f", "json", request.base_url]
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=1,
            timeout_seconds=240.0,
        )

    def parse(self, stdout, stderr, *, output_text=None, target=None, scope=None) -> list[Finding]:
        text = output_text or stdout or ""
        if not text.strip():
            raise AdapterParseError("wafw00f 没有输出可解析内容")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AdapterParseError(f"wafw00f JSON 解析失败: {exc}") from exc
        rows = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        target_id = target.id if target is not None else ""
        for row in rows:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "")
            if url and scope is not None and not scope.check(url, record=True).allowed:
                continue
            if not row.get("detected"):
                continue
            firewall = str(row.get("firewall") or "Unknown")
            detail = f"WAF 存在，本工具不做绕过。wafw00f 识别为 {firewall}；目标 {url}"
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="waf",
                    title=f"WAF: {firewall}",
                    detail=detail,
                    source_module="wafw00f",
                    source_stage="fingerprint",
                    confidence="medium",
                    evidence=f"wafw00f detected={row.get('detected')}; firewall={firewall}; url={url}",
                    reproduce_cmd=f"wafw00f '{url}'",
                    tags=["waf", "wafw00f", "source=外部工具", "no-bypass"],
                    severity="low",
                )
            )
        return findings
