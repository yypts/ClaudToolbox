"""katana 爬虫适配器（仅 js_analysis 阶段，限制深度与速率，不执行 JS）。"""
from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from ..core.model import Finding
from .base import AdapterCommand, AdapterRequest, ReconAdapter, iter_json_lines


class KatanaAdapter(ReconAdapter):
    id = "katana"
    name = "katana"
    binary = "katana"
    install_hint = "安装 ProjectDiscovery katana 并加入 PATH，或配置 tool_paths.katana。"
    stage = "js_analysis"
    requires_authorized = True
    description = "JS/URL 爬虫增强（katana -jsonl，深度/并发/速率来自 RateConfig）"
    output_suffix = ".jsonl"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        cfg = request.cfg.validate()
        rate = max(1, min(int(cfg.per_host_rps), int(cfg.max_rps)))
        cmd = [
            binary,
            "-u",
            request.base_url,
            "-jsonl",
            "-silent",
            "-d",
            str(cfg.max_depth),
            "-c",
            str(max(1, min(int(cfg.max_concurrency), 10))),
            "-rl",
            str(rate),
        ]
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
        base = target.urls[0] if target is not None and target.urls else ""
        for item in iter_json_lines(stdout or ""):
            req = item.get("request") if isinstance(item.get("request"), dict) else {}
            endpoint = str(req.get("endpoint") or req.get("url") or item.get("url") or item.get("endpoint") or "").strip()
            if not endpoint:
                continue
            if endpoint.startswith("/") and base:
                endpoint = urljoin(base, endpoint)
            if not endpoint.startswith(("http://", "https://")):
                continue
            if scope is not None and not scope.check(endpoint, record=True).allowed:
                continue
            if endpoint in seen:
                continue
            seen.add(endpoint)
            resp = item.get("response") if isinstance(item.get("response"), dict) else {}
            status = resp.get("status_code", item.get("status_code", ""))
            source = str(item.get("source") or "")
            detail = f"来自 katana 爬虫 URL 收集；状态码: {status or '-'}"
            if source:
                detail += f"；source={source}"
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="js_endpoint",
                    title=endpoint,
                    detail=detail,
                    source_module="katana",
                    source_stage="js_analysis",
                    confidence="medium",
                    evidence=f"katana endpoint={endpoint}; status={status}",
                    reproduce_cmd=f"curl -sS -I '{endpoint}'  # 建议核实命令；工具未自动访问",
                    tags=["katana", "crawler", "source=外部工具", "js_endpoint", f"status={status or '-'}"],
                    severity="info",
                )
            )
        return findings
