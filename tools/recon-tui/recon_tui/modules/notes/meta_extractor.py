"""页面元信息、链接、表单、标题等静态提取。"""
from __future__ import annotations

import hashlib
import re

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from ..helpers import parse_html
from .common import (
    line_of,
    load_pattern_defs,
    location,
    normalize_space,
    redact_text,
)

_VERSION_RE = re.compile(r"\b\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?\b")
_META_HIGH_KEYS = {"generator", "framework", "build", "build-version", "version"}
_FORM_SENSITIVE_RE = re.compile(r"(?i)(?:/internal|/admin|/api|/login|/auth|/upload|/debug|/graphql|/actuator)")
_SCRIPT_TYPES_INTERESTING = {"module", "application/json", "application/ld+json", "text/template", "text/x-template"}


def _line_in_html(html: str, needle: str) -> int:
    idx = html.find(needle)
    if idx < 0:
        return 1
    return line_of(html, idx)


def run(ctx: ReconContext) -> list[Finding]:
    findings: list[Finding] = []
    defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    seen: set[tuple[str, str]] = set()
    for page in ctx.data.get("pages", []):
        if ctx.cancel_event.is_set():
            break
        page_url = str(page.get("final_url") or page.get("url") or "")
        html = page.get("html") or ""
        if not html:
            continue
        try:
            parsed = parse_html(html)
        except Exception:
            continue
        # ---------------------------------------------------------------- meta
        for meta in parsed.get("meta", []):
            key = (meta.get("name") or meta.get("property") or meta.get("http-equiv") or "").strip().lower()
            value = (meta.get("content") or "").strip()
            if not key and not value:
                continue
            if not value:
                continue
            display = redact_text(value, defs)
            display = sanitize_text(" ".join(display.split()), 500)
            marker = f'<meta {("name" if meta.get("name") else "property" if meta.get("property") else "http-equiv")}="{key}" content="{value}">'
            line = _line_in_html(html, value[:60]) if value[:60] else 1
            loc = location(page_url, line)
            version = _VERSION_RE.search(value)
            category = "meta_info"
            if key in _META_HIGH_KEYS or version:
                confidence = "high"
                tags = ["notes", "meta", f"meta_key={key}", "version_hint"]
            else:
                confidence = "medium"
                tags = ["notes", "meta", f"meta_key={key}"]
            title = f"Meta: {key or '(无名称)'}"
            if version:
                title += f"（版本 {version.group(0)}）"
                tags.append(f"version={version.group(0)[:30]}")
            content_key = f"meta_info:meta:{key}:{normalize_space(display)}"
            if (page_url, content_key) in seen:
                continue
            seen.add((page_url, content_key))
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category=category,
                    title=title,
                    detail=f'meta {key}="{display}"',
                    source_module="meta_extractor",
                    source_stage="notes",
                    confidence=confidence,
                    evidence=sanitize_text(marker, 600),
                    reproduce_cmd=f"curl -sS '{page_url}' | grep -i '<meta'",
                    tags=tags,
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # --------------------------------------------------------------- links
        for link in parsed.get("links", []):
            rel = (link.get("rel") or "").strip().lower()
            href = (link.get("href") or "").strip()
            if not href or not rel:
                continue
            rel_tokens = set(rel.split())
            if not rel_tokens & {"manifest", "alternate", "canonical", "dns-prefetch", "preconnect"}:
                continue
            line = _line_in_html(html, href[:80])
            loc = location(page_url, line)
            content_key = f"meta_info:link:{rel}:{href}"
            if (page_url, content_key) in seen:
                continue
            seen.add((page_url, content_key))
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="meta_info",
                    title=f"Link: rel={rel}",
                    detail=f'link rel="{rel}" href="{sanitize_text(redact_text(href, defs), 300)}"',
                    source_module="meta_extractor",
                    source_stage="notes",
                    confidence="medium",
                    evidence=f'<link rel="{rel}" href="{sanitize_text(href, 300)}">',
                    reproduce_cmd=f"curl -sS '{page_url}' | grep -i '<link'",
                    tags=["notes", "meta", "link", f"rel={rel}"],
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # ------------------------------------------------- title / h1 / base
        title = (parsed.get("title") or "").strip()
        h1 = (parsed.get("h1") or "").strip()
        version_in_title = _VERSION_RE.search(title or "")
        if title and h1 and normalize_space(title) != normalize_space(h1):
            line = _line_in_html(html, title[:60])
            loc = location(page_url, line)
            content_key = f"meta_info:title-h1:{normalize_space(title)}|{normalize_space(h1)}"
            if (page_url, content_key) not in seen:
                seen.add((page_url, content_key))
                findings.append(
                    Finding.create(
                        target_id=ctx.target.id,
                        category="meta_info",
                        title="标题与 H1 差异",
                        detail=f"title=\"{sanitize_text(title, 240)}\"；h1=\"{sanitize_text(h1, 240)}\"",
                        source_module="meta_extractor",
                        source_stage="notes",
                        confidence="high" if version_in_title else "medium",
                        evidence=f"<title>{sanitize_text(title, 200)}</title> / <h1>{sanitize_text(h1, 200)}</h1>",
                        reproduce_cmd=f"curl -sS '{page_url}' | grep -iE '<title|<h1'",
                        tags=["notes", "meta", "title"] + ([f"version={version_in_title.group(0)}"] if version_in_title else []),
                        content_key=content_key,
                        locations=[loc],
                        occurrences=1,
                        severity="info",
                    )
                )
        elif version_in_title:
            loc = location(page_url, _line_in_html(html, title[:60]))
            content_key = f"meta_info:title-version:{normalize_space(title)}"
            if (page_url, content_key) not in seen:
                seen.add((page_url, content_key))
                findings.append(
                    Finding.create(
                        target_id=ctx.target.id,
                        category="meta_info",
                        title=f"标题含版本线索（{version_in_title.group(0)}）",
                        detail=f'title="{sanitize_text(title, 300)}"',
                        source_module="meta_extractor",
                        source_stage="notes",
                        confidence="high",
                        evidence=f"<title>{sanitize_text(title, 300)}</title>",
                        reproduce_cmd=f"curl -sS '{page_url}' | grep -i '<title'",
                        tags=["notes", "meta", "title", "version_hint", f"version={version_in_title.group(0)}"],
                        content_key=content_key,
                        locations=[loc],
                        occurrences=1,
                        severity="info",
                    )
                )
        base_href = (parsed.get("base_href") or "").strip()
        if base_href:
            loc = location(page_url, _line_in_html(html, base_href[:80]))
            content_key = f"meta_info:base:{base_href}"
            if (page_url, content_key) not in seen:
                seen.add((page_url, content_key))
                findings.append(
                    Finding.create(
                        target_id=ctx.target.id,
                        category="meta_info",
                        title="Base href",
                        detail=f"base href=\"{sanitize_text(base_href, 300)}\"",
                        source_module="meta_extractor",
                        source_stage="notes",
                        confidence="medium",
                        evidence=f'<base href="{sanitize_text(base_href, 300)}">',
                        reproduce_cmd=f"curl -sS '{page_url}' | grep -i '<base'",
                        tags=["notes", "meta", "base"],
                        content_key=content_key,
                        locations=[loc],
                        occurrences=1,
                        severity="info",
                    )
                )
        # ------------------------------------------------------------- scripts
        script_items = []
        for script in parsed.get("scripts", []):
            attrs = script.get("attrs", {})
            src = (attrs.get("src") or "").strip()
            stype = (attrs.get("type") or "").strip().lower()
            if src or stype in _SCRIPT_TYPES_INTERESTING:
                script_items.append((src, stype))
        if script_items:
            signature = hashlib.sha256(repr(sorted(script_items)).encode("utf-8")).hexdigest()[:16]
            content_key = f"meta_info:scripts:{signature}"
            loc = location(page_url, 1)
            if (page_url, content_key) not in seen:
                seen.add((page_url, content_key))
                lines = [f"src={safe_src or '-'} type={stype or '-'}" for safe_src, stype in script_items[:30]]
                findings.append(
                    Finding.create(
                        target_id=ctx.target.id,
                        category="meta_info",
                        title=f"脚本引用（{len(script_items)} 个）",
                        detail=sanitize_text("；".join(lines), 2000),
                        source_module="meta_extractor",
                        source_stage="notes",
                        confidence="low",
                        evidence=sanitize_text("; ".join(f"{s or '(inline)'}[{t or 'js'}]" for s, t in script_items[:20]), 800),
                        reproduce_cmd=f"curl -sS '{page_url}' | grep -i '<script'",
                        tags=["notes", "meta", "script_refs", f"script_count={len(script_items)}"],
                        content_key=content_key,
                        locations=[loc],
                        occurrences=1,
                        severity="info",
                    )
                )
        # --------------------------------------------------------------- forms
        for form in parsed.get("forms", []):
            action = (form.get("action") or "").strip()
            method = (form.get("method") or "get").strip().lower()
            enctype = (form.get("enctype") or "").strip()
            target = f"{method.upper()} {action or '(current URL)'}"
            confidence = "medium" if _FORM_SENSITIVE_RE.search(action or "") else "low"
            loc = location(page_url, _line_in_html(html, action[:80]) if action else 1)
            content_key = f"meta_info:form:{method}:{action}:{enctype}"
            if (page_url, content_key) in seen:
                continue
            seen.add((page_url, content_key))
            detail = f"form action=\"{sanitize_text(action or '(空)', 300)}\" method=\"{method}\""
            if enctype:
                detail += f" enctype=\"{sanitize_text(enctype, 100)}\""
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="meta_info",
                    title=f"表单: {target[:120]}",
                    detail=detail,
                    source_module="meta_extractor",
                    source_stage="notes",
                    confidence=confidence,
                    evidence=f'<form action="{sanitize_text(action, 200)}" method="{method}">',
                    reproduce_cmd=f"curl -sS '{page_url}' | grep -i '<form'",
                    tags=["notes", "meta", "form", f"method={method}", f"action={sanitize_text(action, 80)}"],
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
        # --------------------------------------------------------------- xmlns
        for m in re.finditer(r"""xmlns(?::[A-Za-z0-9_-]+)?\s*=\s*["']([^"']+)["']""", html, re.IGNORECASE):
            value = m.group(1).strip()
            if not value:
                continue
            loc = location(page_url, line_of(html, m.start()))
            content_key = f"meta_info:xmlns:{value}"
            if (page_url, content_key) in seen:
                continue
            seen.add((page_url, content_key))
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="meta_info",
                    title="XML 命名空间",
                    detail=f"xmlns=\"{sanitize_text(value, 300)}\"（可能揭示前端框架或模板引擎）",
                    source_module="meta_extractor",
                    source_stage="notes",
                    confidence="low",
                    evidence=sanitize_text(m.group(0), 300),
                    reproduce_cmd=f"curl -sS '{page_url}' | grep -o 'xmlns[^ >]*'",
                    tags=["notes", "meta", "xmlns"],
                    content_key=content_key,
                    locations=[loc],
                    occurrences=1,
                    severity="info",
                )
            )
    # ------------------------------------------------------------- manifests
    for manifest in ctx.data.get("manifests", []):
        manifest_url = str(manifest.get("url") or "")
        page_url = str(manifest.get("page") or manifest_url)
        data = manifest.get("data") or {}
        parts = []
        for key in ("name", "short_name", "description", "start_url", "display"):
            if data.get(key):
                parts.append(f"{key}={data[key]}")
        if not parts:
            continue
        loc = location(page_url, 1)
        content_key = f"meta_info:manifest:{manifest_url}:{'|'.join(parts)}"
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="meta_info",
                title="Web App Manifest",
                detail="；".join(parts),
                source_module="meta_extractor",
                source_stage="notes",
                confidence="high",
                evidence=f"manifest {manifest_url}: " + "; ".join(parts[:6]),
                reproduce_cmd=f"curl -sS '{manifest_url}'",
                tags=["notes", "meta", "manifest", f"manifest_url={manifest_url}"],
                content_key=content_key,
                locations=[loc],
                occurrences=1,
                severity="info",
            )
        )
    ctx.log("info", f"元信息提取完成：{len(findings)} 条 Finding")
    return findings
