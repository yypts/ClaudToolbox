"""sitemap.xml 解析（最多向下取一层子 sitemap，不递归）。"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.errors import ScopeViolation, StageCancelled
from ...core.model import Finding, sanitize_text
from ..helpers import origin_of, truncate_mid

MAX_URLS = 1000
MAX_CHILD_SITEMAPS = 10
MAX_SITEMAP_BYTES = 2_000_000
_LOCAL = lambda tag: tag.rsplit("}", 1)[-1].lower()  # noqa: E731


def _sitemap_origins(ctx: ReconContext) -> list[str]:
    origins: list[str] = []
    for page in ctx.data.get("pages", []):
        final = str(page.get("final_url") or page.get("url") or "")
        if final.startswith(("http://", "https://")):
            origin = origin_of(final)
            if origin not in origins:
                origins.append(origin)
    return origins


def _parse_xml_root(text: str):
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("sitemap 含 DTD/ENTITY 声明，出于安全考虑拒绝解析")
    return ET.fromstring(text)


def _extract_locs(root: ET.Element) -> tuple[str, list[str]]:
    kind = _LOCAL(root.tag)
    locs: list[str] = []
    for elem in root.iter():
        if _LOCAL(elem.tag) == "loc" and elem.text:
            value = elem.text.strip()
            if value and value not in locs:
                locs.append(value)
    return kind, locs


def _get_sitemap(ctx: ReconContext, url: str) -> tuple[str, list[str], str | None]:
    key = "sitemap:" + url
    if key in ctx.completed():
        return "done", [], None
    ctx.progress(f"sitemap: {url}")
    try:
        resp = ctx.http.request(url, method="GET", body_limit=MAX_SITEMAP_BYTES)
    except ScopeViolation as exc:
        return "blocked", [], exc.reason
    if resp.status == 0:
        return "error", [], resp.error or "请求失败"
    if resp.status != 200:
        return f"http-{resp.status}", [], None
    text = resp.text()
    ctx.raw(f"sitemap {url}", truncate_mid(text, 24000))
    try:
        root = _parse_xml_root(text)
        kind, locs = _extract_locs(root)
    except (ET.ParseError, ValueError) as exc:
        return "error", [], f"XML 解析失败: {exc}"
    ctx.mark_completed(key)
    return kind, locs, None


def run(ctx: ReconContext) -> list[Finding]:
    findings: list[Finding] = []
    candidates: list[str] = []
    for origin in _sitemap_origins(ctx):
        candidates.append(origin + "/sitemap.xml")
    for sm in ctx.data.get("sitemap_urls", []):
        if isinstance(sm, str) and sm not in candidates:
            candidates.append(sm)
    # 去重并限制起点数量
    candidates = list(dict.fromkeys(candidates))[:30]
    urls: list[str] = []
    seen: set[str] = set()
    processed_roots: set[str] = set()

    def collect(base_url: str, locs: list[str], *, allow_index: bool) -> None:
        for loc in locs:
            if len(urls) >= MAX_URLS:
                ctx.log("warning", f"sitemap URL 数量达到上限 {MAX_URLS}，其余已截断")
                return
            absolute = urljoin(base_url, loc)
            if not absolute.startswith(("http://", "https://")):
                continue
            if not ctx.scope.check(absolute, record=False).allowed:
                continue
            if absolute in seen:
                continue
            seen.add(absolute)
            urls.append(absolute)

    for cand in candidates:
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 sitemap 解析")
        if len(urls) >= MAX_URLS:
            break
        key = "sitemap:" + cand
        if key in processed_roots:
            continue
        processed_roots.add(key)
        kind, locs, error = _get_sitemap(ctx, cand)
        if error:
            # 404/非 XML 属常见情况，不生成噪声 Finding。范围校验错误已由 ScopeChecker 记录。
            ctx.log("warning" if kind not in {"http-404", "http-403", "http-401"} else "info", f"sitemap {cand} 未解析: {error}")
            continue
        if kind == "error":
            ctx.log("warning", f"sitemap {cand} XML 解析失败")
            continue
        if kind == "sitemapindex":
            # 限制深度 1：只取一层子 sitemap；子 sitemap 若也是 index 则停止。
            for child in locs[:MAX_CHILD_SITEMAPS]:
                if ctx.cancel_event.is_set():
                    raise StageCancelled("用户已中止 sitemap 解析")
                child_url = urljoin(cand, child)
                if ctx.scope.check(child_url, record=False).allowed is False:
                    continue
                child_kind, child_locs, child_error = _get_sitemap(ctx, child_url)
                if child_error:
                    ctx.log("warning", f"子 sitemap {child_url} 未解析: {child_error}")
                    continue
                if child_kind == "urlset":
                    collect(child_url, child_locs, allow_index=False)
                elif child_kind == "sitemapindex":
                    ctx.log("info", f"子 sitemap {child_url} 仍为 sitemapindex，按深度限制不递归")
            if len(locs) > MAX_CHILD_SITEMAPS:
                ctx.log("warning", f"sitemapindex {cand} 子 sitemap 超过 {MAX_CHILD_SITEMAPS} 个，其余已截断")
        elif kind == "urlset":
            collect(cand, locs, allow_index=False)
        else:
            # 根节点不是 sitemap/urlset，跳过。
            ctx.log("info", f"sitemap {cand} 根节点 {kind} 非 urlset/sitemapindex，跳过")
    for u in urls[:MAX_URLS]:
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="url",
                title=u,
                detail=f"来自 sitemap；URL: {u}",
                source_module="sitemap",
                source_stage="active",
                confidence="high",
                evidence=f"sitemap loc={u}",
                reproduce_cmd="echo '请从已保存的 sitemap 原始输出中查看该 URL'",
                tags=["sitemap", "kind=sitemap", "status=-"],
                severity="info",
            )
        )
    ctx.log("info", f"sitemap 解析完成：{len(findings)} 个 URL")
    return findings
