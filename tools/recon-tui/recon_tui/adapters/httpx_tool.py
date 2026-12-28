"""httpx 存活探测适配器。"""
from __future__ import annotations

from typing import Any

from ..core.model import Finding, sanitize_text
from .base import AdapterCommand, AdapterRequest, ReconAdapter, iter_json_lines


class HttpxAdapter(ReconAdapter):
    id = "httpx"
    name = "httpx"
    binary = "httpx"
    install_hint = "安装 ProjectDiscovery httpx（注意与 Python httpx 库区分）并加入 PATH，或配置 tool_paths.httpx。"
    stage = "active"
    requires_authorized = True
    description = "HTTP 存活探测增强（httpx -json）"
    output_suffix = ".jsonl"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        cfg = request.cfg.validate()
        rate = max(1, min(int(cfg.per_host_rps), int(cfg.max_rps)))
        cmd = [
            binary,
            "-u",
            request.base_url,
            "-json",
            "-silent",
            "-no-color",
            "-timeout",
            str(cfg.request_timeout),
            "-rate-limit",
            str(rate),
            "-threads",
            str(max(1, cfg.max_concurrency)),
        ]
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=1,
            timeout_seconds=max(60.0, float(cfg.request_timeout) * 3),
        )

    def parse(self, stdout, stderr, *, output_text=None, target=None, scope=None) -> list[Finding]:
        findings: list[Finding] = []
        target_id = target.id if target is not None else ""
        for item in iter_json_lines(stdout or ""):
            url = str(item.get("url") or item.get("input") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            if scope is not None and not scope.check(url, record=True).allowed:
                continue
            status = item.get("status_code", item.get("status", ""))
            title = sanitize_text(str(item.get("title") or ""), 200)
            server = sanitize_text(str(item.get("webserver") or item.get("server") or ""), 200)
            tech = item.get("tech") or []
            if isinstance(tech, list):
                tech_text = ", ".join(str(t) for t in tech[:20])
            else:
                tech_text = str(tech)
            length = item.get("content_length", item.get("content-length", ""))
            detail = f"HTTP {status} {url}"
            if title:
                detail += f"；标题: {title}"
            if server:
                detail += f"；Server: {server}"
            if tech_text:
                detail += f"；技术: {tech_text}"
            if length not in ("", None):
                detail += f"；长度: {length}"
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="http_service",
                    title=f"HTTP {status}: {url}",
                    detail=sanitize_text(detail, 2000),
                    source_module="httpx",
                    source_stage="active",
                    confidence="high",
                    evidence=f"httpx url={url}; status={status}; title={title}; webserver={server}",
                    reproduce_cmd=f"curl -sS -I '{url}'",
                    tags=["httpx", "source=外部工具", f"status={status}", f"final_url={url}"],
                    severity="info",
                )
            )
        return findings
