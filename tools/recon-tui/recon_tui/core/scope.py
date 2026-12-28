"""范围校验：所有目标请求的唯一出口检查。

规则：
- 裸域名 `example.com` 仅匹配该主机。
- `*.example.com` 匹配其任意子域（不匹配 apex）。
- CIDR 匹配 IP 主机。
- URL 前缀 `https://example.com/app` 仅匹配同 scheme/host/port 且路径在前缀边界内。
- out_of_scope 优先于 in_scope。
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from .errors import ScopeViolation
from .model import BlockedRequest, utc_now

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


def _norm_host(host: str) -> str:
    host = (host or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return ""
    try:
        # 已经是 IP 则保持原样。
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _default_port(scheme: str) -> int | None:
    return {"http": 80, "https": 443}.get(scheme)


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str = ""
    matched: str = ""


class ScopeChecker:
    def __init__(
        self,
        in_scope: list[str] | None = None,
        out_of_scope: list[str] | None = None,
        *,
        on_blocked: Callable[[BlockedRequest], None] | None = None,
        stage: str = "",
        dedupe_blocked: bool = True,
    ):
        self.in_scope = list(in_scope or [])
        self.out_of_scope = list(out_of_scope or [])
        self.on_blocked = on_blocked
        self.stage = stage
        self.dedupe_blocked = dedupe_blocked
        self.blocked: list[BlockedRequest] = []
        self._blocked_keys: set[tuple[str, str]] = set()
        self.allow_rules: list[tuple[str, str]] = []
        self.deny_rules: list[tuple[str, str]] = []
        self._compile()

    # ------------------------------------------------------------------ rules
    @staticmethod
    def _compile_rules(entries: list[str]) -> list[tuple[str, str]]:
        compiled: list[tuple[str, str]] = []
        for raw in entries:
            entry = (raw or "").strip()
            if not entry or entry.startswith("#"):
                continue
            if "://" in entry:
                compiled.append(("url", entry))
                continue
            if "/" in entry:
                try:
                    ipaddress.ip_network(entry, strict=False)
                    compiled.append(("cidr", entry))
                    continue
                except ValueError:
                    pass
            host = entry
            if entry.startswith("*."):
                host = entry[2:]
                compiled.append(("wildcard", _norm_host(host)))
            elif entry.startswith("."):
                compiled.append(("wildcard", _norm_host(entry[1:])))
            else:
                host = _norm_host(entry)
                compiled.append(("exact", host))
        return compiled

    def _compile(self) -> None:
        self.allow_rules = self._compile_rules(self.in_scope)
        self.deny_rules = self._compile_rules(self.out_of_scope)

    def update_rules(self, in_scope: list[str], out_of_scope: list[str]) -> None:
        self.in_scope = list(in_scope or [])
        self.out_of_scope = list(out_of_scope or [])
        self._compile()

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _rule_matches_host(kind: str, value: str, host: str) -> bool:
        if kind == "exact":
            return host == value
        if kind == "wildcard":
            return host != value and host.endswith("." + value)
        if kind == "cidr":
            try:
                return ipaddress.ip_address(host) in ipaddress.ip_network(value, strict=False)
            except ValueError:
                return False
        return False

    @staticmethod
    def _url_rule_matches(rule: str, scheme: str, host: str, port: int | None, path: str) -> bool:
        try:
            sp = urlsplit(rule)
        except ValueError:
            return False
        if sp.scheme.lower() not in {"http", "https"}:
            return False
        if sp.scheme.lower() != scheme:
            return False
        rule_host = _norm_host(sp.hostname or "")
        if rule_host != host:
            # URL 前缀规则不支持通配符；需要通配符时请使用域名规则 + 单独端口约束。
            return False
        rule_port = sp.port or _default_port(sp.scheme.lower())
        if rule_port != port:
            return False
        prefix = sp.path or "/"
        if not prefix.startswith("/"):
            prefix = "/" + prefix
        target_path = path or "/"
        if prefix == "/":
            return True
        if target_path == prefix:
            return True
        if not prefix.endswith("/"):
            prefix += "/"
        return target_path.startswith(prefix)

    def _match_rules(
        self,
        rules: list[tuple[str, str]],
        scheme: str,
        host: str,
        port: int | None,
        path: str,
    ) -> str | None:
        for kind, value in rules:
            if kind == "url":
                if self._url_rule_matches(value, scheme, host, port, path):
                    return f"url:{value}"
            elif self._rule_matches_host(kind, value, host):
                return f"{kind}:{value}"
        return None

    def _host_allowed(self, host: str) -> tuple[bool, str, str]:
        host = _norm_host(host)
        if not host:
            return False, "缺少主机名", ""
        denied = None
        for kind, value in self.deny_rules:
            if self._rule_matches_host(kind, value, host):
                denied = f"{kind}:{value}"
                break
        if denied:
            return False, f"命中 out_of_scope ({denied})", denied
        allowed = None
        for kind, value in self.allow_rules:
            if self._rule_matches_host(kind, value, host):
                allowed = f"{kind}:{value}"
                break
        if allowed:
            return True, f"命中 in_scope ({allowed})", allowed
        return False, "不在 in_scope 范围", ""

    # ----------------------------------------------------------------- public
    def check_host(self, host: str, *, record: bool = False, url_hint: str | None = None) -> ScopeDecision:
        allowed, reason, matched = self._host_allowed(host)
        if not allowed and record:
            self.record_blocked(url_hint or f"dns://{_norm_host(host)}", reason)
        return ScopeDecision(allowed, "" if allowed else reason, matched)

    def check(self, url: str, *, record: bool = True) -> ScopeDecision:
        """校验 HTTP(S) URL。record=True 时记录拒绝项。"""
        try:
            sp = urlsplit(url)
        except ValueError as exc:
            reason = f"URL 解析失败: {exc}"
            if record:
                self.record_blocked(url, reason)
            return ScopeDecision(False, reason)
        scheme = (sp.scheme or "").lower()
        if scheme not in {"http", "https"}:
            reason = f"不支持的 scheme: {scheme or '空'}"
            if record:
                self.record_blocked(url, reason)
            return ScopeDecision(False, reason)
        if sp.username or sp.password:
            reason = "URL 中包含认证凭据，已拒绝（凭据不会发送到目标）"
            if record:
                self.record_blocked(url, reason)
            return ScopeDecision(False, reason)
        host = _norm_host(sp.hostname or "")
        if not host:
            reason = "URL 缺少主机名"
            if record:
                self.record_blocked(url, reason)
            return ScopeDecision(False, reason)
        try:
            port = sp.port or _default_port(scheme)
        except ValueError:
            reason = "URL 端口非法"
            if record:
                self.record_blocked(url, reason)
            return ScopeDecision(False, reason)
        denied = self._match_rules(self.deny_rules, scheme, host, port, sp.path or "/")
        if denied:
            reason = f"命中 out_of_scope ({denied})"
            if record:
                self.record_blocked(url, reason)
            return ScopeDecision(False, reason)
        allowed = self._match_rules(self.allow_rules, scheme, host, port, sp.path or "/")
        if allowed:
            return ScopeDecision(True, "", allowed)
        reason = "不在 in_scope 范围"
        if record:
            self.record_blocked(url, reason)
        return ScopeDecision(False, reason)

    def require(self, url: str) -> None:
        decision = self.check(url)
        if not decision.allowed:
            raise ScopeViolation(url, decision.reason)

    def record_blocked(self, url: str, reason: str) -> BlockedRequest:
        key = (url, reason)
        if self.dedupe_blocked and key in self._blocked_keys:
            # 已记录；返回现有占位。
            for item in self.blocked:
                if (item.url, item.reason) == key:
                    return item
        item = BlockedRequest(url=url, reason=reason, stage=self.stage, timestamp=utc_now())
        self._blocked_keys.add(key)
        self.blocked.append(item)
        if self.on_blocked:
            self.on_blocked(item)
        return item

    def summary(self) -> str:
        allow = ", ".join(self.in_scope) if self.in_scope else "未设置"
        deny = ", ".join(self.out_of_scope) if self.out_of_scope else "-"
        return f"允许: {allow} | 排除: {deny}"

    def is_empty(self) -> bool:
        return not self.in_scope
