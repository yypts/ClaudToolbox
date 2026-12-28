"""ffuf 可选目录发现适配器。仅在用户显式选择“使用 ffuf”时启用。"""
from __future__ import annotations

import json
from typing import Any

from ..core.model import Finding
from .base import AdapterCommand, AdapterParseError, AdapterRequest, ReconAdapter


class FfufAdapter(ReconAdapter):
    id = "ffuf"
    name = "ffuf"
    binary = "ffuf"
    install_hint = "安装 ffuf 并确保在 PATH 中，或在 ~/.recon-tui/config.yaml 的 tool_paths.ffuf 指定路径。"
    stage = "directory"
    requires_authorized = True
    description = "目录发现可选替代（显式选择“使用 ffuf”时启用，此时不执行 dirsearch）"
    output_suffix = ".json"

    def estimated_requests(self, request: AdapterRequest) -> int:
        if request.wordlist is None:
            return 1
        try:
            return sum(
                1
                for line in request.wordlist.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        except OSError:
            return 1

    def build_cmd(self, request: AdapterRequest) -> AdapterCommand:
        binary = self.binary_path()
        cfg = request.cfg.validate()
        if request.wordlist is None:
            raise ValueError("ffuf 需要 wordlist")
        rate = max(1, min(int(cfg.per_host_rps), int(cfg.max_rps)))
        threads = max(1, int(cfg.max_concurrency))
        estimate = self.estimated_requests(request)
        target = request.base_url.rstrip("/") + "/FUZZ"
        cmd = [
            binary,
            "-u",
            target,
            "-w",
            str(request.wordlist),
            "-of",
            "json",
            "-o",
            str(request.output_path),
            "-t",
            str(threads),
            "-rate",
            str(rate),
            "-timeout",
            str(cfg.request_timeout),
            "-fc",
            "404",
            "-s",
        ]
        timeout = max(60.0, estimate / max(1, rate) * 1.8 + cfg.request_timeout + 30.0)
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=estimate,
            timeout_seconds=min(timeout, 7200.0),
        )

    def parse(
        self,
        stdout: str,
        stderr: str,
        *,
        output_text: str | None = None,
        target=None,
        scope: Any = None,
    ) -> list[Finding]:
        if output_text is None:
            raise AdapterParseError("ffuf 未产生 JSON 输出文件")
        try:
            data = json.loads(output_text) if output_text.strip() else {}
        except json.JSONDecodeError as exc:
            raise AdapterParseError(f"ffuf JSON 解析失败: {exc}") from exc
        results = data.get("results", []) if isinstance(data, dict) else []
        if not isinstance(results, list):
            raise AdapterParseError("ffuf JSON results 字段不是数组")
        findings: list[Finding] = []
        seen: set[str] = set()
        target_id = target.id if target is not None else ""
        for row in results:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "").strip()
            if not url or url in seen or not url.startswith(("http://", "https://")):
                continue
            if scope is not None and not scope.check(url, record=True).allowed:
                continue
            seen.add(url)
            status = row.get("status", "")
            length = row.get("length", "")
            redirect = row.get("redirectlocation", "") or ""
            ctype = row.get("content-type", row.get("content_type", "")) or ""
            detail = (
                f"URL: {url}；状态码: {status or '-'}；响应长度: {length if length != '' else '-'}；"
                f"类型: {ctype or '-'}；重定向: {redirect or '-'}；来源: ffuf"
            )
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="path",
                    title=url,
                    detail=detail,
                    source_module="ffuf",
                    source_stage="directory",
                    confidence="high",
                    evidence=f"HTTP {status or '-'}; length={length if length != '' else '-'}; redirect={redirect or '-'}",
                    reproduce_cmd=f"curl -sS -I '{url}'",
                    tags=[
                        "directory",
                        "ffuf",
                        f"status={status or '-'}",
                        f"length={length if length != '' else '-'}",
                        "kind=ffuf",
                    ],
                    severity="info",
                )
            )
        return findings
