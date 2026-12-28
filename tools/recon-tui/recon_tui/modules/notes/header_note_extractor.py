"""响应头备注提取：只采集属性与配置线索，Set-Cookie 不采集值。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from .common import load_pattern_defs, location, normalize_space, redact_text

_VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)*")
_DEBUG_VALUE_RE = re.compile(r"(?i)(debug|dev|test|staging|beta|trace)")


def _cookie_attrs(value: str) -> tuple[str, list[str]]:
    parts = [p.strip() for p in str(value).split(";") if p.strip()]
    if not parts:
        return "", []
    name = parts[0].split("=", 1)[0].strip()
    attrs: list[str] = []
    for attr in parts[1:]:
        key = attr.split("=", 1)[0].strip()
        if key and key.lower() not in {a.lower() for a in attrs}:
            attrs.append(key)
    return name, attrs


def _csp_summary(value: str) -> str:
    parts = []
    m = re.search(r"(?i)(?:^|;)\s*report-uri\s+([^;]+)", value)
    if m:
        parts.append("report-uri=" + _safe(" ".join(m.group(1).split()), 120))
    m = re.search(r"(?i)(?:^|;)\s*report-to\s+([^;]+)", value)
    if m:
        parts.append("report-to=" + _safe(" ".join(m.group(1).split()), 80))
    parts.append("nonce=" + ("存在" if re.search(r"(?i)['\"]?nonce-", value) else "不存在"))
    return "；".join(parts)


def _safe(value: str, limit: int = 200) -> str:
    return sanitize_text(" ".join(str(value).split()), limit)


def run(ctx: ReconContext) -> list[Finding]:
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    cfg = ctx.app_cfg.load_yaml_rule("header_notes.yaml", {}) or {}
    exclude = {str(x).lower() for x in cfg.get("custom_x_exclude", [])} if isinstance(cfg, dict) else set()
    arch_headers = {str(x).lower() for x in cfg.get("architecture_headers", [])} if isinstance(cfg, dict) else set()
    debug_headers = {str(x).lower() for x in cfg.get("debug_headers", [])} if isinstance(cfg, dict) else set()
    framework_version_headers = {str(x).lower() for x in cfg.get("framework_version_headers", [])} if isinstance(cfg, dict) else set()
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for page in ctx.data.get("pages", []):
        if ctx.cancel_event.is_set():
            break
        page_url = str(page.get("final_url") or page.get("url") or "")
        loc = location(page_url, 1)
        for header_name, value in page.get("headers") or []:
            name = str(header_name).strip()
            lower = name.lower()
            value = str(value)
            if not name or value == "":
                continue
            category = "header_note"
            title = ""
            detail = ""
            confidence = "medium"
            severity = "info"
            tags = ["notes", "header_note", f"header={lower}"]
            raw_evidence = _safe(redact_text(f"{name}: {value}", defs), 500)

            def add_finding(content_key: str, c: str = confidence, sv: str = severity) -> None:
                if (page_url, content_key) in seen:
                    return
                seen.add((page_url, content_key))
                findings.append(
                    Finding.create(
                        target_id=ctx.target.id,
                        category=category,
                        title=title,
                        detail=sanitize_text(detail, 1200),
                        source_module="header_note_extractor",
                        source_stage="notes",
                        confidence=c,
                        evidence=sanitize_text(raw_evidence, 800),
                        reproduce_cmd=f"curl -sS -D - -o /dev/null '{page_url}'",
                        tags=list(tags),
                        content_key=content_key,
                        locations=[loc],
                        occurrences=1,
                        severity=sv,
                    )
                )

            if lower == "set-cookie":
                cname, attrs = _cookie_attrs(value)
                if not cname:
                    continue
                attr_text = "; ".join(attrs) if attrs else "（无属性）"
                title = f"Set-Cookie 属性: {cname}"
                detail = f"Set-Cookie 仅采集属性（值为空/已省略）: {cname}; {attr_text}"
                # 原始输出也仅保留属性；绝不能出现 cookie value。
                raw_evidence = f"{name}: {cname}=<redacted>; {attr_text}" if attrs else f"{name}: {cname}=<redacted>"
                tags += ["set_cookie", "cookie-value-redacted", "attrs=" + ",".join(a.lower() for a in attrs[:8])]
                content_key = f"header_note:set-cookie:{cname}:{','.join(a.lower() for a in attrs)}"
                add_finding(content_key, "medium", "info")
                continue
            if lower in {"content-security-policy", "content-security-policy-report-only"}:
                summary = _csp_summary(value)
                title = "CSP 配置线索"
                detail = f"Content-Security-Policy 配置线索: {summary}"
                tags += ["csp", "reporting"]
                content_key = f"header_note:csp:{normalize_space(summary)}"
                add_finding(content_key, "medium", "info")
                continue
            if lower == "access-control-allow-origin":
                title = "CORS 配置线索"
                detail = f"Access-Control-Allow-Origin: {_safe(value, 200)}"
                confidence = "medium"
                severity = "low" if value.strip() == "*" else "info"
                tags += ["cors"]
                content_key = f"header_note:cors:{normalize_space(_safe(value, 200))}"
                add_finding(content_key, confidence, severity)
                continue
            if lower == "strict-transport-security":
                max_age = ""
                m = re.search(r"(?i)max-age=(\d+)", value)
                if m:
                    max_age = m.group(1)
                flags = []
                if re.search(r"(?i)includesubdomains", value):
                    flags.append("includeSubDomains")
                if re.search(r"(?i)preload", value):
                    flags.append("preload")
                title = "HSTS 配置线索"
                detail = f"Strict-Transport-Security: max-age={max_age or '未设置'}；{'; '.join(flags) if flags else '无额外标志'}"
                tags += ["hsts"]
                content_key = f"header_note:hsts:{max_age}:{','.join(flags)}"
                add_finding(content_key, "low", "info")
                continue
            if lower == "server":
                if _VERSION_RE.search(value):
                    title = "版本泄露: Server"
                    detail = f"Server 响应头包含版本号: {_safe(value, 200)}"
                    confidence = "high"
                    severity = "low"
                    tags += ["version_leak", "server"]
                    content_key = f"header_note:server-version:{normalize_space(_safe(value, 200))}"
                    add_finding(content_key, confidence, severity)
                continue
            if lower in {"x-aspnet-version", "x-aspnetmvc-version", "x-generator"}:
                title = f"框架版本泄露: {name}"
                detail = f"{name}: {_safe(value, 200)}"
                confidence = "high"
                severity = "low"
                tags += ["version_leak", "framework"]
                content_key = f"header_note:framework-version:{lower}:{normalize_space(_safe(value, 200))}"
                add_finding(content_key, confidence, severity)
                continue
            if lower in debug_headers:
                # X-Debug/X-Env/X-Node 任意值都是调试模式线索；X-Powered-By 仅在含调试/版本信息时记录。
                if lower == "x-powered-by":
                    if not (_DEBUG_VALUE_RE.search(value) or _VERSION_RE.search(value)):
                        continue
                title = f"调试线索: {name}"
                detail = f"响应头 {name}: {_safe(value, 200)}"
                confidence = "high"
                severity = "low"
                tags += ["debug", "debug_header"]
                content_key = f"header_note:debug:{lower}:{normalize_space(_safe(value, 200))}"
                add_finding(content_key, confidence, severity)
                continue
            if lower in arch_headers:
                title = f"架构线索: {name}"
                detail = f"响应头 {name}: {_safe(value, 220)}"
                confidence = "medium"
                severity = "info"
                tags += ["architecture", "backend_hint"]
                content_key = f"header_note:arch:{lower}:{normalize_space(_safe(value, 220))}"
                add_finding(content_key, confidence, severity)
                continue
            # 其他 X-* 自定义头（排除安全头与已处理头）
            if lower.startswith("x-") and lower not in exclude:
                safe_value = _safe(redact_text(value, defs), 200)
                title = f"自定义响应头: {name}"
                detail = f"自定义响应头 {name}: {safe_value}"
                confidence = "medium"
                severity = "info"
                tags += ["custom_header"]
                content_key = f"header_note:custom:{lower}:{normalize_space(safe_value)}"
                add_finding(content_key, confidence, severity)
    ctx.log("info", f"响应头备注提取完成：{len(findings)} 条")
    return findings
