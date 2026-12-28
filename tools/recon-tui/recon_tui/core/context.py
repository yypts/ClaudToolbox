"""阶段运行上下文与模块注册辅助。"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .config import AppConfig
from .dns_client import DnsClient
from .http_client import HttpClient
from .model import Finding, RateConfig, Target, utc_now
from .ratelimit import RateLimiter, RequestBudget
from .scope import ScopeChecker


@dataclass
class RawItem:
    stage: str
    label: str
    text: str
    timestamp: str = field(default_factory=utc_now)


class ReconContext:
    """一次阶段运行期间共享的依赖、数据与回调。"""

    def __init__(
        self,
        *,
        stage: str,
        target: Target,
        cfg: RateConfig,
        app_cfg: AppConfig,
        scope: ScopeChecker,
        limiter: RateLimiter,
        budget: RequestBudget,
        http: HttpClient,
        public_http: HttpClient,
        dns: DnsClient,
        public_dns: DnsClient,
        cancel_event: threading.Event,
        prior_findings: list[Finding],
        stage_state: dict[str, Any],
        data: dict[str, Any] | None = None,
        options: dict[str, Any],
        adapters: Any,
        confirm_tool: Callable[[list[str], Any, str], bool] | None = None,
        confirm_sensitive: Callable[[list[dict[str, Any]]], bool] | None = None,
        progress_cb: Callable[[str, int | None, int | None], None] | None = None,
        log_cb: Callable[[str, str], None] | None = None,
        raw_cb: Callable[[RawItem], None] | None = None,
    ):
        self.stage = stage
        self.target = target
        self.cfg = cfg
        self.app_cfg = app_cfg
        self.scope = scope
        self.limiter = limiter
        self.budget = budget
        self.http = http
        self.public_http = public_http
        self.dns = dns
        self.public_dns = public_dns
        self.cancel_event = cancel_event
        self.prior_findings = list(prior_findings)
        self.stage_state = stage_state
        self.options = dict(options)
        self.adapters = adapters
        self.findings: list[Finding] = []
        self.data: dict[str, Any] = data if data is not None else {}
        self._confirm_tool = confirm_tool
        self._confirm_sensitive = confirm_sensitive
        self._progress_cb = progress_cb
        self._log_cb = log_cb
        self._raw_cb = raw_cb
        self.raw_items: list[RawItem] = []
        self.progress_message = ""

    # --------------------------------------------------------------- callbacks
    def log(self, level: str, message: str) -> None:
        if self._log_cb:
            self._log_cb(level, message)

    def raw(self, label: str, text: str, *, max_len: int = 65_536) -> None:
        text = str(text or "")
        if len(text) > max_len:
            text = text[: max_len - 20] + "\n...[原始输出已截断]"
        item = RawItem(stage=self.stage, label=label, text=text)
        self.raw_items.append(item)
        if self._raw_cb:
            self._raw_cb(item)

    def progress(self, message: str, current: int | None = None, total: int | None = None) -> None:
        self.progress_message = message
        if self._progress_cb:
            self._progress_cb(message, current, total)

    def confirm_tool(self, cmd: list[str], adapter: Any, description: str = "") -> bool:
        if not self._confirm_tool:
            self.log("warning", "未提供外部工具确认回调，出于安全考虑拒绝执行外部工具")
            return False
        return bool(self._confirm_tool(cmd, adapter, description))

    def confirm_sensitive(self, files: list[dict[str, Any]]) -> bool:
        if not self._confirm_sensitive:
            self.log("warning", "未提供敏感文件探测确认回调，出于安全考虑拒绝执行")
            return False
        return bool(self._confirm_sensitive(files))

    # ---------------------------------------------------------------- progress
    def completed(self) -> set[str]:
        raw = self.stage_state.setdefault("completed", set())
        if not isinstance(raw, set):
            raw = set(raw or [])
            self.stage_state["completed"] = raw
        return raw

    def is_completed(self, key: str) -> bool:
        return key in self.completed()

    def mark_completed(self, key: str) -> None:
        self.completed().add(key)

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def add_many(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)

    # -------------------------------------------------------------- data access
    def all_domain_names(self) -> list[str]:
        names: list[str] = []
        for f in self.prior_findings + self.findings:
            if f.category == "domain" and f.title:
                name = f.title.strip().lower().rstrip(".")
                if name.startswith("接管线索") or " " in name:
                    continue
                if name not in names:
                    names.append(name)
        return names

    def error(self, message: str) -> None:
        self.log("error", message)
