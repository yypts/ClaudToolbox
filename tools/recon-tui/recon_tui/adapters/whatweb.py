"""whatweb 技术指纹适配器。"""
from __future__ import annotations

import json
from typing import Any

from ..core.model import Finding
from .base import AdapterCommand, AdapterParseError, AdapterRequest, ReconAdapter


class WhatwebAdapter(ReconAdapter):
    id = "whatweb"
    name = "whatweb"
    binary = "whatweb"
    install_hint = "安装 whatweb 并加入 PATH，或配置 tool_paths.whatweb。"
    stage = "fingerprint"
    requires_authorized = True
    description = "技术指纹增强（whatweb --log-json）"
    output_suffix = ".json"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        cmd = [
            binary,
            "--log-json",
            str(request.output_path),
            "--no-errors",
            "--color=never",
            request.base_url,
        ]
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=1,
            timeout_seconds=180.0,
        )

    def parse(self, stdout, stderr, *, output_text=None, target=None, scope=None) -> list[Finding]:
        text = output_text or stdout or ""
        if not text.strip():
            raise AdapterParseError("whatweb 没有输出可解析内容")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AdapterParseError(f"whatweb JSON 解析失败: {exc}") from exc
        rows = data if isinstance(data, list) else [data]
        findings: list[Finding] = []
        target_id = target.id if target is not None else ""
        for row in rows:
            if not isinstance(row, dict):
                continue
            target_url = str(row.get("target") or "")
            if target_url and scope is not None and not scope.check(target_url, record=True).allowed:
                continue
            plugins = row.get("plugins") or {}
            if not isinstance(plugins, dict):
                continue
            for name, info in plugins.items():
                if name.lower() in {"country", "ip", "header", "httpserver"}:
                    continue
                version = ""
                detail_extra = ""
                if isinstance(info, dict):
                    version = str(info.get("version") or "")
                    detail_extra = str(info.get("string") or "")
                title = f"{name}" + (f" {version}" if version else "")
                detail = f"whatweb 静态/主动指纹: {name}"
                if version:
                    detail += f" 版本 {version}"
                if detail_extra:
                    detail += f"；{detail_extra[:300]}"
                detail += f"；目标 {target_url or request_target(target)}"
                findings.append(
                    Finding.create(
                        target_id=target_id,
                        category="technology",
                        title=title,
                        detail=detail,
                        source_module="whatweb",
                        source_stage="fingerprint",
                        confidence="high" if version else "medium",
                        evidence=f"whatweb plugin={name}; version={version or '-'}; target={target_url}",
                        reproduce_cmd=f"whatweb '{target_url}'",
                        tags=["whatweb", "technology", "source=外部工具", f"tech={name}"],
                        severity="info",
                    )
                )
        return findings


def request_target(target) -> str:
    return getattr(target, "primary_domain", "") or ""
