"""naabu 端口发现适配器。"""
from __future__ import annotations

from typing import Any

from ..core.model import Finding
from .base import AdapterCommand, AdapterRequest, ReconAdapter, iter_json_lines


class NaabuAdapter(ReconAdapter):
    id = "naabu"
    name = "naabu"
    binary = "naabu"
    install_hint = "安装 ProjectDiscovery naabu 并加入 PATH，或配置 tool_paths.naabu。"
    stage = "port_scan"
    requires_authorized = True
    description = "端口发现增强（naabu -json，top-ports 100）"
    output_suffix = ".jsonl"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        cfg = request.cfg.validate()
        host = (target.primary_domain if (target := request.target) else "") or ""
        rate = max(1, min(int(cfg.per_host_rps), int(cfg.max_rps)))
        cmd = [
            binary,
            "-host",
            host,
            "-json",
            "-silent",
            "-rate",
            str(rate),
            "-timeout",
            str(int(cfg.request_timeout) * 1000),
            "-top-ports",
            "100",
        ]
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=100,
            timeout_seconds=600.0,
        )

    def parse(self, stdout, stderr, *, output_text=None, target=None, scope=None) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, int]] = set()
        target_id = target.id if target is not None else ""
        for item in iter_json_lines(stdout or ""):
            host = str(item.get("host") or item.get("ip") or "").strip().lower()
            try:
                port = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            if not host or not (0 < port < 65536):
                continue
            if scope is not None:
                if not scope.check_host(host, record=True, url_hint=f"tcp://{host}:{port}").allowed:
                    continue
            if (host, port) in seen:
                continue
            seen.add((host, port))
            ip = str(item.get("ip") or "")
            detail = f"开放端口: {host}:{port}" + (f"（IP {ip}）" if ip else "") + "；来自 naabu（外部工具）"
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="port",
                    title=f"{host}:{port}",
                    detail=detail,
                    source_module="naabu",
                    source_stage="port_scan",
                    confidence="high",
                    evidence=f"naabu host={host}; port={port}; ip={ip}",
                    reproduce_cmd=f"nc -vz -w 3 {host} {port}  # 骨架命令",
                    tags=["naabu", "port", "source=外部工具", f"port={port}"],
                    severity="info",
                )
            )
        return findings
