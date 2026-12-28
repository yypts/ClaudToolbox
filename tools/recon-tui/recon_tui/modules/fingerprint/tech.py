"""技术栈指纹识别（静态规则匹配，不执行 JS）。"""
from __future__ import annotations

import re
from typing import Any

from ...core.context import ReconContext
from ...core.model import Finding
from ..helpers import cookie_names, header_map, parse_html, regexes


def _compile(pattern: str):
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        try:
            return re.compile(re.escape(pattern), re.IGNORECASE)
        except re.error:
            return None


def _page_context(page: dict) -> dict[str, Any]:
    html = page.get("html") or ""
    parsed = parse_html(html) if html else {}
    headers = header_map(page.get("headers") or [], cookie_names_only=False)
    cookies = cookie_names(page.get("headers") or [])
    scripts = []
    inline_js = []
    for script in parsed.get("scripts", []):
        attrs = script.get("attrs", {})
        src = attrs.get("src")
        if src:
            scripts.append(src)
        if script.get("inline"):
            inline_js.append(script["inline"])
    meta = " ".join(
        f'<meta name="{m.get("name", "")}" property="{m.get("property", "")}" http-equiv="{m.get("http-equiv", "")}" content="{m.get("content", "")}">'
        for m in parsed.get("meta", [])
    )
    links = " ".join(
        f'<link rel="{l.get("rel", "")}" href="{l.get("href", "")}">'
        for l in parsed.get("links", [])
    )
    return {
        "headers": headers,
        "cookies": cookies,
        "scripts": scripts,
        "meta": meta,
        "html": html,
        "url": page.get("final_url") or page.get("url") or "",
        "js": "\n".join(inline_js),
        "links": links,
    }


def _match_rule(rule: dict, pc: dict[str, Any]) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []

    def add(kind: str, pattern: str, value: str, *, strong: bool = False) -> None:
        matches.append({"type": kind, "pattern": pattern, "value": value, "strong": strong})

    # headers
    for header_name, patterns in (rule.get("headers") or {}).items():
        value = pc["headers"].get(str(header_name).lower(), "")
        if not value:
            continue
        for pattern in regexes(patterns):
            rx = _compile(str(pattern))
            if rx and rx.search(value):
                safe_value = value if str(header_name).lower() != "set-cookie" else "cookie 属性/名称"
                add("headers", str(pattern), f"{header_name}: {safe_value}", strong=True)
    # cookies（仅名称）
    for pattern in regexes(rule.get("cookies")):
        rx = _compile(str(pattern))
        if not rx:
            continue
        for cookie in pc["cookies"]:
            if rx.search(cookie):
                add("cookies", str(pattern), f"cookie={cookie}", strong=True)
                break
    # script src
    script_targets = pc["scripts"] + [pc["url"]]
    for pattern in regexes(rule.get("scripts")):
        rx = _compile(str(pattern))
        if not rx:
            continue
        for src in script_targets:
            if rx.search(src or ""):
                add("scripts", str(pattern), src[:240], strong=True)
                break
    # meta
    for pattern in regexes(rule.get("meta")):
        rx = _compile(str(pattern))
        if rx and rx.search(pc["meta"] + " " + pc["links"] + " " + pc["html"]):
            strong = "generator" in str(pattern).lower()
            add("meta", str(pattern), "meta generator/标签匹配", strong=strong)
    # url
    for pattern in regexes(rule.get("url")):
        rx = _compile(str(pattern))
        if rx and rx.search(pc["url"]):
            add("url", str(pattern), pc["url"][:240])
    # html（弱）
    for pattern in regexes(rule.get("html")):
        rx = _compile(str(pattern))
        if rx and rx.search(pc["html"] + "\n" + pc["links"]):
            add("html", str(pattern), "HTML 内容匹配")
    # js（仅内联脚本/已静态收集文本，不执行）
    for pattern in regexes(rule.get("js")):
        rx = _compile(str(pattern))
        if rx and rx.search(pc["js"]):
            add("js", str(pattern), "内联/静态 JS 文本匹配")
    return matches


def _version_hint(pc: dict, rule_name: str) -> str:
    hay = " ".join(
        [
            pc["headers"].get("server", ""),
            pc["headers"].get("x-powered-by", ""),
            pc["meta"],
            " ".join(pc["scripts"]),
        ]
    )
    patterns = [
        rf"{re.escape(rule_name)}[/ @\-]?v?(\d+(?:\.\d+)+)",
        rf"{re.escape(rule_name.lower())}/(\d+(?:\.\d+)+)",
    ]
    for pat in patterns:
        m = re.search(pat, hay, re.IGNORECASE)
        if m:
            return m.group(1)[:40]
    return ""


def run(ctx: ReconContext) -> list[Finding]:
    data = ctx.app_cfg.load_yaml_rule("technologies.yaml", {}) or {}
    rules = data.get("technologies", []) if isinstance(data, dict) else []
    pages = ctx.data.get("pages", [])
    if not pages:
        ctx.log("info", "技术指纹：没有可用的 HTTP 页面数据（请先执行主动探测）")
        return []
    if not rules:
        ctx.log("warning", "技术指纹规则为空或无法加载")
        return []
    findings: list[Finding] = []
    seen_names: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict) or not rule.get("name"):
            continue
        name = str(rule["name"])
        all_matches: list[dict[str, Any]] = []
        pages_hit: set[str] = set()
        for page in pages:
            pc = _page_context(page)
            matches = _match_rule(rule, pc)
            if matches:
                pages_hit.add(page.get("final_url") or page.get("url") or "")
                for m in matches:
                    key = (m["type"], m["pattern"])
                    if key not in {(x["type"], x["pattern"]) for x in all_matches}:
                        all_matches.append(m)
        if not all_matches:
            continue
        strong = any(m["strong"] for m in all_matches)
        confidence = "high" if (strong or len(all_matches) >= 2) else "low"
        if name in seen_names:
            continue
        seen_names.add(name)
        categories = rule.get("categories") or []
        if isinstance(categories, str):
            categories = [categories]
        evidence = "\n".join(f"{m['type']}: {m['pattern']} => {m['value']}" for m in all_matches[:8])
        version = ""
        for page in pages:
            pc = _page_context(page)
            version = _version_hint(pc, name)
            if version:
                break
        detail = f"类别: {', '.join(str(c) for c in categories) or '-'}；匹配信号: {len(all_matches)} 个"
        if confidence == "high":
            detail += "（强信号/多信号）"
        else:
            detail += "（单信号弱匹配）"
        if version:
            detail += f"；版本线索: {version}"
        detail += f"；命中页面: {len(pages_hit)} 个"
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="technology",
                title=name,
                detail=detail,
                source_module="tech",
                source_stage="fingerprint",
                confidence=confidence,
                evidence=evidence[:2000],
                reproduce_cmd="curl -sS -D - -o /dev/null '<目标 URL>'  # 对照响应头与页面静态引用",
                tags=["technology", f"tech={name}"] + [f"category={c}" for c in categories[:4]],
                severity="info",
            )
        )
        ctx.log("info", f"技术命中: {name} ({confidence}, {len(all_matches)} 信号)")
    ctx.log("info", f"技术指纹识别完成：{len(findings)} 项")
    return findings
