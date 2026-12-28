"""WAF 存在性识别。只做特征判断，不绕过、不探测绕过方法。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding
from ..helpers import cookie_names, header_map, regexes


def run(ctx: ReconContext) -> list[Finding]:
    data = ctx.app_cfg.load_yaml_rule("waf_signatures.yaml", {}) or {}
    signatures = data.get("signatures", []) if isinstance(data, dict) else []
    pages = ctx.data.get("pages", [])
    if not pages:
        ctx.log("info", "WAF 识别：没有可用的 HTTP 页面数据")
        return []
    if not signatures:
        ctx.log("warning", "WAF 规则为空或无法加载")
        return []
    detected: dict[str, dict] = {}
    for sig in signatures:
        if not isinstance(sig, dict) or not sig.get("name"):
            continue
        name = str(sig["name"])
        strong_signals: list[str] = []
        weak_signals: list[str] = []
        hit_pages: list[str] = []
        for page in pages:
            headers = header_map(page.get("headers") or [], cookie_names_only=False)
            cookies = cookie_names(page.get("headers") or [])
            html = page.get("html") or ""
            page_hit = False
            for hname, pattern in (sig.get("headers") or {}).items():
                value = headers.get(str(hname).lower(), "")
                if not value:
                    continue
                for pat in regexes(pattern):
                    try:
                        if re.search(str(pat), value, re.IGNORECASE):
                            strong_signals.append(f"header {hname} ~ {pat}")
                            page_hit = True
                    except re.error:
                        continue
            for pat in regexes(sig.get("cookies")):
                try:
                    rx = re.compile(str(pat), re.IGNORECASE)
                except re.error:
                    continue
                for cookie in cookies:
                    if rx.search(cookie):
                        strong_signals.append(f"cookie {cookie}")
                        page_hit = True
            for pat in regexes(sig.get("body")):
                if not html:
                    continue
                try:
                    rx = re.compile(str(pat), re.IGNORECASE)
                except re.error:
                    continue
                if rx.search(html):
                    weak_signals.append(f"body ~ {pat}")
                    page_hit = True
            if page_hit:
                hit_pages.append(page.get("final_url") or page.get("url") or "")
        strong_signals = list(dict.fromkeys(strong_signals))
        weak_signals = list(dict.fromkeys(weak_signals))
        # 强信号为 header/cookie；仅 body 时需要至少两个独立特征，降低误报。
        if not strong_signals and len(weak_signals) < 2:
            continue
        info = detected.setdefault(name, {"strong": [], "weak": [], "pages": []})
        info["strong"].extend(s for s in strong_signals if s not in info["strong"])
        info["weak"].extend(s for s in weak_signals if s not in info["weak"])
        for p in hit_pages:
            if p not in info["pages"]:
                info["pages"].append(p)

    findings: list[Finding] = []
    for name, info in detected.items():
        confidence = "high" if info["strong"] else "medium"
        signals = info["strong"] + info["weak"]
        detail = (
            f"WAF 存在，本工具不做绕过。识别依据: {len(signals)} 个静态特征；"
            f"命中页面: {len(info['pages'])} 个。仅标志判断，不保证识别准确。"
        )
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="waf",
                title=f"WAF: {name}",
                detail=detail,
                source_module="waf",
                source_stage="fingerprint",
                confidence=confidence,
                evidence="\n".join(signals[:10])[:2000],
                reproduce_cmd="curl -sS -D - -o /dev/null '<目标 URL>'  # 对照响应头/WAF 特征",
                tags=["waf", f"waf={name}", "no-bypass"],
                severity="low",
            )
        )
        ctx.log("warning", f"WAF 命中: {name}（本工具不做绕过）")
    if not findings:
        ctx.log("info", "WAF 识别：未命中内置 WAF 特征")
    return findings
