"""核心数据模型。"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import asdict, dataclass, field, fields
from typing import Any

STAGES: list[str] = [
    "passive",
    "dns_enum",
    "active",
    "fingerprint",
    "directory",
    "js_analysis",
    "notes",
    "port_scan",
]

STAGE_LABELS: dict[str, str] = {
    "passive": "被动侦察",
    "dns_enum": "DNS 枚举",
    "active": "主动探测",
    "fingerprint": "指纹识别",
    "directory": "目录发现",
    "js_analysis": "JS 分析",
    "notes": "页面备注",
    "port_scan": "端口发现",
}

# 这些阶段会向目标或目标相关资产发起主动请求，必须获得授权。
ACTIVE_STAGES: set[str] = {
    "dns_enum",
    "active",
    "fingerprint",
    "directory",
    "js_analysis",
    "port_scan",
}

# notes 阶段默认只消费已下载内容。只有其中的敏感文件探测子项需要授权。
CONDITIONALLY_ACTIVE_STAGES: set[str] = {"notes"}

CATEGORIES: list[str] = [
    "domain",
    "ip",
    "dns_record",
    "http_service",
    "tls_cert",
    "technology",
    "waf",
    "path",
    "js_endpoint",
    "js_secret",
    "url",
    "header",
    "robots",
    "sitemap",
    "port",
    "whois",
    "page_comment",
    "html_comment",
    "js_comment",
    "dev_marker",
    "meta_info",
    "hidden_field",
    "data_attr",
    "inline_config",
    "error_leak",
    "header_note",
    "sensitive_pattern",
    "sensitive_file",
]

# UI 展示和聚合时使用的分组。
CATEGORY_GROUPS: dict[str, list[str]] = {
    "域名与 DNS": ["domain", "dns_record", "ip", "whois"],
    "存活服务": ["http_service", "tls_cert", "header"],
    "路径与端点": ["path", "js_endpoint", "url", "robots", "sitemap"],
    "技术与备注": [
        "technology",
        "waf",
        "js_secret",
        "page_comment",
        "html_comment",
        "js_comment",
        "dev_marker",
        "meta_info",
        "hidden_field",
        "data_attr",
        "inline_config",
        "header_note",
        "sensitive_pattern",
    ],
    "错误页泄露": ["error_leak"],
    "敏感文件": ["sensitive_file"],
    "端口": ["port"],
}


def new_id(prefix: str = "f") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _dc_to_dict(obj: Any) -> dict[str, Any]:
    return {f.name: getattr(obj, f.name) for f in fields(obj)}


@dataclass
class Target:
    id: str = field(default_factory=lambda: new_id("t"))
    name: str = ""
    primary_domain: str = ""
    urls: list[str] = field(default_factory=list)
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    notes: str = ""
    authorized: bool = False
    authorization_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return _dc_to_dict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Target":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})

    def scope_summary(self) -> str:
        allow = ", ".join(self.in_scope) if self.in_scope else "未设置"
        deny = ", ".join(self.out_of_scope) if self.out_of_scope else "-"
        return f"允许: {allow} | 排除: {deny}"


@dataclass
class Finding:
    id: str = field(default_factory=lambda: new_id("f"))
    target_id: str = ""
    category: str = ""
    title: str = ""
    detail: str = ""
    source_module: str = ""
    source_stage: str = ""
    confidence: str = "medium"  # high / medium / low
    evidence: str = ""
    reproduce_cmd: str | None = None
    tags: list[str] = field(default_factory=list)
    discovered_at: str = field(default_factory=utc_now)
    severity: str = "info"  # info / low / medium / high

    # 聚合与"查看完整"所需的非持久化或辅助字段。
    # content_key 用于跨来源合并同一条备注/模式；occurrences 由 aggregator 维护。
    content_key: str = field(default="", repr=False, compare=False)
    occurrences: int = 1
    locations: list[str] = field(default_factory=list, repr=False)
    full_value: str | None = field(default=None, repr=False, compare=False)

    # 兼容别名：外部适配器常见字段。
    @property
    def summary(self) -> str:
        text = " ".join((self.detail or self.title or "").split())
        return text if len(text) <= 140 else text[:137] + "..."

    def add_location(self, location: str) -> None:
        if location and location not in self.locations:
            self.locations.append(location)

    def to_dict(self, include_full: bool = False, include_transient: bool = False) -> dict[str, Any]:
        data = _dc_to_dict(self)
        data.pop("full_value", None)
        if not include_transient:
            data.pop("content_key", None)
            data.pop("locations", None)
        if include_full and self.full_value is not None:
            data["full_value"] = self.full_value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        known = {f.name for f in fields(cls)}
        data = {k: v for k, v in data.items() if k in known}
        # 会话文件原则上不包含完整密钥，这里再做一次防御性清理。
        data.pop("full_value", None)
        f = cls(**data)
        # 从 JSON 反序列化后修复列表字段。
        if not isinstance(f.tags, list):
            f.tags = list(f.tags or [])
        if not isinstance(f.locations, list):
            f.locations = list(f.locations or [])
        return f

    @classmethod
    def create(
        cls,
        *,
        target_id: str,
        category: str,
        title: str,
        detail: str = "",
        source_module: str = "",
        source_stage: str = "",
        confidence: str = "medium",
        evidence: str = "",
        reproduce_cmd: str | None = None,
        tags: list[str] | None = None,
        severity: str = "info",
        content_key: str = "",
        full_value: str | None = None,
        locations: list[str] | None = None,
        occurrences: int = 1,
    ) -> "Finding":
        return cls(
            target_id=target_id,
            category=category,
            title=title,
            detail=detail,
            source_module=source_module,
            source_stage=source_stage,
            confidence=confidence,
            evidence=evidence,
            reproduce_cmd=reproduce_cmd,
            tags=list(tags or []),
            severity=severity,
            content_key=content_key,
            full_value=full_value,
            locations=list(locations or []),
            occurrences=max(1, int(occurrences)),
        )


@dataclass
class RateConfig:
    max_rps: int = 5
    max_concurrency: int = 10
    # 0 表示不限制请求总数（默认不再设置 10000 上限）
    max_total_requests: int = 0
    per_host_rps: int = 5
    request_timeout: int = 10
    max_depth: int = 3
    user_agent: str = "recon-tui/0.1 (authorized-security-test)"

    def validate(self) -> "RateConfig":
        self.max_rps = max(1, min(int(self.max_rps), 1000))
        self.per_host_rps = max(1, min(int(self.per_host_rps), 1000))
        self.max_concurrency = max(1, min(int(self.max_concurrency), 64))
        self.max_total_requests = max(0, int(self.max_total_requests))
        self.request_timeout = max(1, min(int(self.request_timeout), 300))
        self.max_depth = max(0, min(int(self.max_depth), 10))
        self.user_agent = str(self.user_agent or "recon-tui/0.1 (authorized-security-test)")[:256]
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "RateConfig":
        known = {f.name for f in fields(cls)}
        cfg = cls(**{k: v for k, v in (data or {}).items() if k in known})
        return cfg.validate()


@dataclass
class BlockedRequest:
    url: str
    reason: str
    timestamp: str = field(default_factory=utc_now)
    stage: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_SAFE_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def sanitize_text(value: str, max_len: int = 4000) -> str:
    """清理控制字符并限制长度，供日志和报告使用。"""
    value = _SAFE_TEXT_RE.sub(" ", str(value or ""))
    return value if len(value) <= max_len else value[: max_len - 1] + "…"
