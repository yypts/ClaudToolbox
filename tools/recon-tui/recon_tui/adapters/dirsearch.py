"""目录发现默认适配器：dirsearch（参数列表调用、预算预扣、JSON 输出解析）。"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..core.config import AppConfig
from ..core.model import Finding
from .base import AdapterCommand, AdapterParseError, AdapterRequest, ReconAdapter

_EXTENSIONS = "php,asp,aspx,jsp,html,htm,js,json,txt,bak,old,zip,tar,gz,sql,env,ini,conf,config,xml,yml,yaml"
_PROGRESS_RE = re.compile(r"\]\s+\d+%\s+(\d+)/(\d+)")


class DirsearchAdapter(ReconAdapter):
    id = "dirsearch"
    name = "dirsearch"
    binary = "dirsearch"
    install_hint = (
        "请安装 dirsearch（Python 包，随包分发）或使用 --fallback-dir 切换到内置字典模式；"
        "目录发现阶段不会静默降级。"
    )
    stage = "directory"
    requires_authorized = True
    is_default = True
    fallback_id = "builtin_dir_enum"
    description = "目录/路径发现默认工具（JSON 输出，-w 内置字典，--max-rate 来自 RateConfig）"

    def __init__(self, app_cfg: AppConfig):
        super().__init__(app_cfg)
        self._format_mode: str | None = None

    def format_mode(self) -> str:
        """检测 --format=json（旧版/规范）或 -O json（新版）。"""
        if self._format_mode is not None:
            return self._format_mode
        help_text = self.help_text()
        if re.search(r"(?m)^\s*--format(?:=|\s)", help_text):
            self._format_mode = "legacy"
        elif "--output-formats" in help_text or re.search(r"(?m)^\s*-O\b", help_text):
            self._format_mode = "modern"
        else:
            # 无可读 help 时采用题目规范的 --format=json；执行失败会显式报错，不静默降级。
            self._format_mode = "legacy"
        return self._format_mode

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
            raise ValueError("dirsearch 需要 wordlist")
        rate = max(1, min(int(cfg.per_host_rps), int(cfg.max_rps)))
        threads = max(1, int(cfg.max_concurrency))
        estimate = self.estimated_requests(request)
        mode = self.format_mode()
        cmd: list[str] = [
            binary,
            "-u",
            request.base_url,
            "-e",
            _EXTENSIONS,
            "-w",
            str(request.wordlist),
        ]
        if mode == "legacy":
            cmd.append("--format=json")
        else:
            cmd.extend(["-O", "json"])
        cmd.extend(
            [
                "-o",
                str(request.output_path),
                "-t",
                str(threads),
                f"--max-rate={rate}",
                f"--timeout={cfg.request_timeout}",
                f"--user-agent={cfg.user_agent}",
                "--exclude-status=404",
                "--full-url",
                "--no-color",
            ]
        )
        # 不传 --random-agent（默认关闭）。旧版该选项为无参数开关，传入 =false 会报错；
        # 新版也没有显式 =false 语义，因此以“缺省即禁用”保证不做 UA 伪装。
        timeout = max(60.0, estimate / max(1, rate) * 1.8 + cfg.request_timeout + 30.0)
        timeout = min(timeout, 7200.0)
        return AdapterCommand(
            adapter_id=self.id,
            name=self.name,
            cmd=cmd,
            output_path=request.output_path,
            estimated_requests=estimate,
            timeout_seconds=timeout,
        )

    def request_count(self, stdout: str, output_text: str | None = None) -> int | None:
        text = stdout or ""
        counts: list[int] = []
        size_match = re.search(r"Wordlist size:\s*(\d+)", text)
        if size_match:
            counts.append(int(size_match.group(1)))
        # 进度行形如 [... ] 80% 4/5；取分母最大的那个，至少覆盖最后一条结果之前的请求。
        matches = _PROGRESS_RE.findall(text)
        if matches:
            best = max(matches, key=lambda pair: (int(pair[1]), int(pair[0])))
            counts.extend([int(best[0]), int(best[1])])
        if counts:
            return max(counts)
        return None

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
            raise AdapterParseError("dirsearch 未产生 JSON 输出文件")
        if not output_text.strip():
            raise AdapterParseError("dirsearch JSON 输出为空")
        try:
            data = json.loads(output_text)
        except json.JSONDecodeError as exc:
            raise AdapterParseError(f"dirsearch JSON 解析失败: {exc}") from exc
        if isinstance(data, dict):
            results = data.get("results", [])
        elif isinstance(data, list):
            results = data
        else:
            raise AdapterParseError("dirsearch JSON 根结构不是对象/数组")
        if not isinstance(results, list):
            raise AdapterParseError("dirsearch JSON results 字段不是数组")
        findings: list[Finding] = []
        seen: set[str] = set()
        target_id = target.id if target is not None else ""
        for row in results:
            if not isinstance(row, dict):
                continue
            url = str(row.get("url") or "").strip()
            if not url or url in seen:
                continue
            if not url.startswith(("http://", "https://")):
                continue
            if scope is not None and not scope.check(url, record=True).allowed:
                continue
            seen.add(url)
            status = row.get("status", "")
            length = row.get("content-length", row.get("content_length", ""))
            redirect = row.get("redirect", row.get("redirectlocation", "")) or ""
            ctype = row.get("content-type", row.get("content_type", "")) or ""
            detail = (
                f"URL: {url}；状态码: {status or '-'}；响应长度: {length if length != '' else '-'}；"
                f"类型: {ctype or '-'}；重定向: {redirect or '-'}"
            )
            tags = [
                "directory",
                "dirsearch",
                f"status={status or '-'}",
                f"length={length if length != '' else '-'}",
                "kind=dirsearch",
            ]
            findings.append(
                Finding.create(
                    target_id=target_id,
                    category="path",
                    title=url,
                    detail=detail,
                    source_module="dirsearch",
                    source_stage="directory",
                    confidence="high",
                    evidence=f"HTTP {status or '-'}; length={length if length != '' else '-'}; redirect={redirect or '-'}",
                    reproduce_cmd=f"curl -sS -I '{url}'",
                    tags=tags,
                    severity="info",
                )
            )
        return findings

    def command_preview(self, request: AdapterRequest) -> str:
        return self.build_cmd(request).display
