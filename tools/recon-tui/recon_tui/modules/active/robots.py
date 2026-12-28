"""robots.txt 获取与解析。Disallow 路径生成 path Finding；sitemap 线索供下一模块使用。"""
from __future__ import annotations

from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.errors import ScopeViolation, StageCancelled
from ...core.http_client import HttpClient
from ...core.model import Finding, sanitize_text
from ..helpers import origin_of, truncate_mid


def _origins(ctx: ReconContext) -> list[str]:
    origins: list[str] = []
    for page in ctx.data.get("pages", []):
        final = str(page.get("final_url") or page.get("url") or "")
        if final.startswith(("http://", "https://")):
            origin = origin_of(final)
            if origin not in origins:
                origins.append(origin)
    if not origins:
        domain = (ctx.target.primary_domain or "").strip().lower()
        if domain:
            for scheme in ("https", "http"):
                candidate = f"{scheme}://{domain}"
                if ctx.scope.check_host(domain, record=False).allowed and candidate not in origins:
                    origins.append(candidate)
    return origins


def _parse_robots(text: str) -> tuple[list[str], list[str], list[str], list[str]]:
    disallow: list[str] = []
    sitemaps: list[str] = []
    agents: list[str] = []
    crawl_delays: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "disallow" and value:
            disallow.append(value)
        elif key == "sitemap" and value:
            sitemaps.append(value)
        elif key == "user-agent" and value:
            agents.append(value)
        elif key == "crawl-delay" and value:
            crawl_delays.append(value)
    return list(dict.fromkeys(disallow)), list(dict.fromkeys(sitemaps)), list(dict.fromkeys(agents)), list(dict.fromkeys(crawl_delays))


def run(ctx: ReconContext) -> list[Finding]:
    findings: list[Finding] = []
    disallow_urls: list[str] = ctx.data.setdefault("robots_disallow", [])
    sitemap_urls: list[str] = ctx.data.setdefault("sitemap_urls", [])
    for origin in _origins(ctx):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 robots.txt 解析")
        key = "robots:" + origin
        if key in ctx.completed():
            continue
        url = urljoin(origin + "/", "robots.txt")
        ctx.progress(f"robots.txt: {origin}")
        try:
            resp = ctx.http.request(url, method="GET", body_limit=262_144)
        except ScopeViolation as exc:
            ctx.log("warning", f"范围校验拒绝 robots.txt {url}: {exc.reason}")
            continue
        if resp.status == 0:
            ctx.log("warning", f"robots.txt 请求失败 {url}: {resp.error}")
            continue
        if resp.status in {401, 403}:
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="robots",
                    title="robots.txt 观察项",
                    detail=f"{url} 返回 HTTP {resp.status}（访问受限）；未获取到规则内容。",
                    source_module="robots",
                    source_stage="active",
                    confidence="low",
                    evidence=f"GET {url} -> HTTP {resp.status}",
                    reproduce_cmd=f"curl -sS -i '{url}'",
                    tags=["robots", "kind=robots", "observation=restricted"],
                    severity="low",
                )
            )
            ctx.mark_completed(key)
            continue
        if resp.status != 200:
            ctx.log("info", f"robots.txt {url} 返回 HTTP {resp.status}，跳过")
            ctx.mark_completed(key)
            continue
        text = resp.text()
        ctx.raw(f"robots.txt {origin}", truncate_mid(text, 24000))
        anomalies: list[str] = []
        lowered = text.lstrip().lower()
        if lowered.startswith("<!doctype html") or lowered.startswith("<html") or "text/html" in resp.content_type.lower():
            anomalies.append("返回内容疑似 HTML 页面而非 robots 文本")
        disallow, sitemaps, agents, crawl_delays = _parse_robots(text)
        if not (disallow or sitemaps or agents):
            anomalies.append("HTTP 200 但未解析到 User-agent/Disallow/Sitemap 指令")
        if anomalies:
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="robots",
                    title="robots.txt 观察项",
                    detail=f"{url}：" + "；".join(anomalies),
                    source_module="robots",
                    source_stage="active",
                    confidence="medium",
                    evidence=truncate_mid(text.strip()[:400], 400),
                    reproduce_cmd=f"curl -sS '{url}'",
                    tags=["robots", "kind=robots", "observation=anomaly"],
                    severity="low",
                )
            )
        for path in disallow:
            full = urljoin(origin + "/", path.lstrip("/")) if path.startswith("/") else urljoin(origin + "/", path)
            if full not in disallow_urls:
                disallow_urls.append(full)
            safe_path = sanitize_text(path, 300)
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="path",
                    title=f"robots.txt: Disallow {safe_path}",
                    detail=f"robots.txt 声明 Disallow: {safe_path}；完整 URL: {full}",
                    source_module="robots",
                    source_stage="active",
                    confidence="high",
                    evidence=f"Disallow: {safe_path}",
                    reproduce_cmd=f"curl -sS '{url}'",
                    tags=["robots", "kind=robots", "status=-", "source=robots.txt"],
                    severity="info",
                )
            )
        for sm in sitemaps:
            absolute = urljoin(origin + "/", sm)
            if absolute not in sitemap_urls:
                sitemap_urls.append(absolute)
        ctx.raw(
            f"robots.txt 解析摘要 {origin}",
            f"User-agent: {', '.join(agents) or '-'}\nDisallow: {len(disallow)} 条\nSitemap: {', '.join(sitemaps) or '-'}\nCrawl-Delay: {', '.join(crawl_delays) or '-'}",
        )
        ctx.mark_completed(key)
    ctx.log("info", f"robots.txt 解析完成：{len(findings)} 条 Finding，{len(sitemap_urls)} 个 Sitemap 线索")
    return findings
