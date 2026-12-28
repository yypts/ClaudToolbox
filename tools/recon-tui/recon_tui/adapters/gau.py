"""gau 被动历史 URL 适配器（仅查询公开数据源，不直接请求目标）。"""
from __future__ import annotations

from typing import Any

from ..core.model import Finding
from .base import AdapterCommand, AdapterRequest, ReconAdapter


class GauAdapter(ReconAdapter):
    id = "gau"
    name = "gau"
    binary = "gau"
    install_hint = "安装 gau（或 gauplus）并加入 PATH，或配置 tool_paths.gau。"
    stage = "passive"
    requires_authorized = False
    description = "被动 URL 收集增强（gau --subs <domain>，仅公开数据源）"
    output_suffix = ".txt"

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        domain = self.domain(request)
        cmd = [binary, "--subs", domain]
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=1,
            timeout_seconds=300.0,
        )

    def parse(self, stdout, stderr, *, output_text=None, target=None, scope=None) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[str] = set()
        target_id = target.id if target is not None else ""
        for line in (stdout or "").splitlines():
            url = line.strip()
            if not url.startswith(("http://", "https://")) or url in seen:
                continue
            seen.add(url)
            # 被动结果不产生范围外请求；仅记录范围内的 URL。
            if scope is not None and not scope.check(url, record=False).allowed:
                continue
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="url",
                    title=url,
                    detail="来自 gau 被动历史 URL 收集（公开数据源增强）",
                    source_module="gau",
                    source_stage="passive",
                    confidence="medium",
                    evidence=f"gau url={url}",
                    reproduce_cmd=f"gau --subs {target.primary_domain if target else '<domain>'}",
                    tags=["gau", "wayback", "source=外部工具", "kind=gau"],
                    severity="info",
                )
            )
        return findings
