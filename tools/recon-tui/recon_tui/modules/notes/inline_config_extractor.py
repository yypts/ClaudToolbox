"""内联脚本/JS 配置、硬编码 URL/路径、调试开关提取（纯静态）。"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from .common import (
    js_and_inline_sources,
    line_of,
    load_pattern_defs,
    location,
    normalize_space,
    redact_text,
)

_OBJECT_RE = re.compile(r"(?s)(window\.__CONFIG__|window\.config)\s*=\s*\{([^{}]{0,4000})\}")
_PAIR_RE = re.compile(
    r"""(?P<key>[A-Za-z_$][\w$]*|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")\s*:\s*"""
    r"""(?P<val>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|true|false|null|-?\d+(?:\.\d+)?)"""
)
_ASSIGN_RE = re.compile(
    r"""\b(?:var|let|const)\s+(API_BASE|BASE_URL|API_URL|API_ENDPOINT|BASE_PATH|UPLOAD_URL|CDN_URL)\s*=\s*['"]([^'"]{1,400})['"]"""
)
_ENV_RE = re.compile(
    r"""process\.env\.([A-Z][A-Z0-9_]{1,80})(?:\s*(?:\|\||\?\?)\s*['"]([^'"]{0,300})['"])?"""
)
_URL_RE = re.compile(r"""['"](https?://[^'"\s<>\\]{3,500})['"]""")
_PATH_RE = re.compile(r"""['"](/[A-Za-z0-9_.\-/]{1,160})['"]""")
_CDN_HOSTS = {
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "ajax.googleapis.com",
    "maxcdn.bootstrapcdn.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "use.fontawesome.com",
    "kit.fontawesome.com",
    "googletagmanager.com",
    "www.googletagmanager.com",
    "google-analytics.com",
    "www.google-analytics.com",
    "cdn.shopify.com",
    "cdn.symfony.com",
    "cdn.datatables.net",
    "cdn.ckeditor.com",
    "cdn.tailwindcss.com",
}
_STATIC_SUFFIXES = (
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
)
_SKIP_PATH_PREFIXES = ("//", "/static/", "/assets/", "/images/", "/img/", "/css/", "/js/", "/fonts/")


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _safe(value: str, defs) -> str:
    return sanitize_text(" ".join(redact_text(value, defs).split()), 220)


def _line(content: str, idx: int) -> int:
    return line_of(content, idx)


def run(ctx: ReconContext) -> list[Finding]:
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    endpoint_values = set(ctx.data.get("js_endpoint_values") or set())
    marker_cfg = ctx.app_cfg.load_yaml_rule("dev_marker_patterns.yaml", {}) or {}
    debug_rx = None
    if isinstance(marker_cfg, dict) and marker_cfg.get("debug_flag_regex"):
        try:
            debug_rx = re.compile(str(marker_cfg["debug_flag_regex"]), re.IGNORECASE | re.MULTILINE)
        except re.error:
            debug_rx = None
    findings: list[Finding] = []
    per_source_seen: set[tuple[str, str]] = set()
    max_records = 800
    truncated = False

    def add(finding: Finding) -> None:
        nonlocal truncated
        key = (str(finding.locations[0].rsplit(":", 1)[0] if finding.locations else ""), finding.content_key)
        if key in per_source_seen:
            return
        per_source_seen.add(key)
        if len(findings) >= max_records:
            truncated = True
            return
        findings.append(finding)

    for source_label, content in js_and_inline_sources(ctx):
        if ctx.cancel_event.is_set() or len(findings) >= max_records:
            break
        config_spans: list[tuple[int, int]] = []
        # ---- window.__CONFIG__ / window.config 对象
        for match in _OBJECT_RE.finditer(content):
            expr = match.group(1)
            body = match.group(2)
            config_spans.append(match.span())
            pairs: list[tuple[str, str]] = []
            for pair in _PAIR_RE.finditer(body):
                key = _strip_quotes(pair.group("key"))
                value = _strip_quotes(pair.group("val"))
                if not key:
                    continue
                safe_value = _safe(value, defs)
                pairs.append((key, safe_value))
            if not pairs:
                continue
            loc = location(source_label, _line(content, match.start()))
            text = "; ".join(f"{k}={v}" for k, v in pairs)
            strong = any(re.search(r"(?i)(api|base|url|endpoint|debug)", k) for k, _ in pairs)
            confidence = "high" if strong else "medium"
            content_key = "inline_config:object:" + hashlib.sha256(f"{expr}|{text}".encode("utf-8")).hexdigest()[:16]
            add(
                Finding.create(
                    target_id=ctx.target.id,
                    category="inline_config",
                    title=f"内联配置: {expr}",
                    detail=f"内联配置对象 {expr}: {sanitize_text(text, 1500)}",
                    source_module="inline_config_extractor",
                    source_stage="notes",
                    confidence=confidence,
                    evidence=sanitize_text(match.group(0), 1000),
                    reproduce_cmd=f"echo '在已下载 JS/内联脚本中搜索 {expr}'",
                    tags=["notes", "inline_config", f"config={expr}", f"keys={','.join(k for k, _ in pairs)[:120]}"],
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # ---- 变量形式 API_BASE / BASE_URL 等
        for match in _ASSIGN_RE.finditer(content):
            name, value = match.group(1), _safe(match.group(2), defs)
            loc = location(source_label, _line(content, match.start()))
            add(
                Finding.create(
                    target_id=ctx.target.id,
                    category="inline_config",
                    title=f"内联配置: {name}",
                    detail=f'配置项 {name}="{value}"',
                    source_module="inline_config_extractor",
                    source_stage="notes",
                    confidence="medium",
                    evidence=sanitize_text(match.group(0), 500),
                    reproduce_cmd=f"echo '在已下载 JS/内联脚本中搜索 {name}'",
                    tags=["notes", "inline_config", f"key={name}"],
                    content_key=f"inline_config:var:{name}:{normalize_space(value)}",
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # ---- process.env 字面量/回退值
        env_seen: set[str] = set()
        for match in _ENV_RE.finditer(content):
            name = match.group(1)
            fallback = match.group(2)
            if name in env_seen:
                continue
            env_seen.add(name)
            if not fallback and not re.search(r"(?i)(API|URL|BASE|ENDPOINT|DEBUG|ENV|HOST|DOMAIN|PORT)", name):
                continue
            value = _safe(fallback or "（运行时读取）", defs)
            loc = location(source_label, _line(content, match.start()))
            add(
                Finding.create(
                    target_id=ctx.target.id,
                    category="inline_config",
                    title=f"内联配置: process.env.{name}",
                    detail=f"process.env.{name} 字面量/回退值: {value}",
                    source_module="inline_config_extractor",
                    source_stage="notes",
                    confidence="medium" if fallback else "low",
                    evidence=sanitize_text(match.group(0), 500),
                    reproduce_cmd=f"echo '在已下载 JS 中搜索 process.env.{name}'",
                    tags=["notes", "inline_config", "process_env", f"key={name}"],
                    content_key=f"inline_config:env:{name}:{normalize_space(value)}",
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # ---- 硬编码 URL / 域名（排除常见 CDN 与字体库）
        url_seen: set[str] = set()
        for match in _URL_RE.finditer(content):
            if any(a <= match.start() < b for a, b in config_spans):
                continue
            url = match.group(1).strip()
            if "${" in url or "{{" in url or url in endpoint_values or url in url_seen:
                continue
            try:
                host = (urlsplit(url).hostname or "").lower()
            except ValueError:
                continue
            if not host or host in _CDN_HOSTS or host.endswith(".googleapis.com") or host.endswith("gstatic.com"):
                continue
            url_seen.add(url)
            loc = location(source_label, _line(content, match.start()))
            add(
                Finding.create(
                    target_id=ctx.target.id,
                    category="inline_config",
                    title=f"硬编码 URL: {host}",
                    detail=f"硬编码 URL/域名: {sanitize_text(url, 500)}",
                    source_module="inline_config_extractor",
                    source_stage="notes",
                    confidence="medium",
                    evidence=sanitize_text(match.group(0), 500),
                    reproduce_cmd=f"echo '在已下载 JS 中搜索域名 {host}'",
                    tags=["notes", "inline_config", "hardcoded_url", f"host={host}"],
                    content_key=f"inline_config:url:{url}",
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # ---- 硬编码路径（与 JS 端点提取结果去重）
        path_seen: set[str] = set()
        for match in _PATH_RE.finditer(content):
            if any(a <= match.start() < b for a, b in config_spans):
                continue
            path = match.group(1).strip()
            if path in endpoint_values or path in path_seen:
                continue
            if path.endswith(_STATIC_SUFFIXES) or path.startswith(_SKIP_PATH_PREFIXES):
                continue
            if len(path) < 3 or path.count("/") < 2:
                # 只保留有业务含义的多段路径，降低噪声。
                continue
            path_seen.add(path)
            loc = location(source_label, _line(content, match.start()))
            add(
                Finding.create(
                    target_id=ctx.target.id,
                    category="inline_config",
                    title=f"硬编码路径: {path}",
                    detail=f"硬编码路径: {path}（未在 4.6 端点提取中出现）",
                    source_module="inline_config_extractor",
                    source_stage="notes",
                    confidence="low",
                    evidence=sanitize_text(match.group(0), 400),
                    reproduce_cmd=f"echo '在已下载 JS 中搜索路径 {path}'",
                    tags=["notes", "inline_config", "hardcoded_path"],
                    content_key=f"inline_config:path:{path}",
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # ---- 调试开关
        if debug_rx is not None:
            for match in debug_rx.finditer(content):
                key, value = match.group(1), match.group(2)
                key_l = key.lower()
                value_l = value.lower()
                risky = False
                if key_l in {"isproduction", "is_production", "production"} and value_l == "false":
                    risky = True
                elif value_l == "true" and key_l != "production" and (
                    "debug" in key_l or "dev" in key_l or key_l in {"development", "is_debug"}
                ):
                    risky = True
                if not risky:
                    continue
                loc = location(source_label, _line(content, match.start()))
                add(
                    Finding.create(
                        target_id=ctx.target.id,
                        category="dev_marker",
                        title=f"调试开关: {key}={value}",
                        detail=f"硬编码调试开关: {key} = {value}，可能在生产环境开启调试能力。",
                        source_module="inline_config_extractor",
                        source_stage="notes",
                        confidence="medium",
                        evidence=sanitize_text(match.group(0), 300),
                        reproduce_cmd=f"echo '在已下载 JS/内联脚本中搜索 {key} = {value}'",
                        tags=["notes", "dev_marker", "debug_flag", f"marker={key}={value}"],
                        content_key=f"dev_marker:flag:{key_l}={value_l}",
                        locations=[loc],
                        occurrences=1,
                        severity="low",
                    )
                )
    if truncated:
        ctx.log("warning", f"内联配置提取达到 {max_records} 条上限，部分结果已截断")
    ctx.log("info", f"内联配置/硬编码线索提取完成：{len(findings)} 条")
    return findings
