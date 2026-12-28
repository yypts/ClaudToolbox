"""主动阶段：下载同源 Web App Manifest，供页面备注模块静态提取。

备注模块自身不新增请求；manifest 在主动阶段下载。
"""
from __future__ import annotations

import json
from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.errors import ScopeViolation, StageCancelled
from ...core.model import sanitize_text
from ..helpers import parse_html, same_origin, truncate_mid

MAX_MANIFESTS = 10


def _manifest_links(page: dict) -> list[str]:
    html = page.get("html") or ""
    if not html:
        return []
    parsed = parse_html(html)
    links: list[str] = []
    base = page.get("final_url") or page.get("url") or ""
    for link in parsed.get("links", []):
        rel = (link.get("rel") or "").lower().split()
        if "manifest" in rel and link.get("href"):
            absolute = urljoin(base, link["href"].strip())
            if absolute not in links:
                links.append(absolute)
    return links


def run(ctx: ReconContext) -> list[dict]:
    manifests = ctx.data.setdefault("manifests", [])
    seen: set[str] = set()
    for page in ctx.data.get("pages", []):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 manifest 下载")
        if len(manifests) >= MAX_MANIFESTS:
            break
        page_url = page.get("final_url") or page.get("url") or ""
        for manifest_url in _manifest_links(page):
            if manifest_url in seen or len(manifests) >= MAX_MANIFESTS:
                continue
            seen.add(manifest_url)
            if not manifest_url.startswith(("http://", "https://")):
                continue
            if not same_origin(page_url, manifest_url):
                ctx.log("info", f"manifest {manifest_url} 与页面不同源，跳过下载")
                continue
            key = "manifest:" + manifest_url
            if key in ctx.completed():
                continue
            ctx.progress(f"manifest: {manifest_url}")
            try:
                resp = ctx.http.request(manifest_url, method="GET", body_limit=65_536)
            except ScopeViolation as exc:
                ctx.log("warning", f"范围校验拒绝 manifest {manifest_url}: {exc.reason}")
                continue
            if resp.status != 200:
                ctx.log("info", f"manifest {manifest_url} 返回 HTTP {resp.status}")
                ctx.mark_completed(key)
                continue
            text = resp.text()
            ctx.raw(f"manifest {manifest_url}", truncate_mid(text, 16000))
            try:
                data = json.loads(text)
                if not isinstance(data, dict):
                    data = {}
            except (ValueError, json.JSONDecodeError) as exc:
                ctx.log("warning", f"manifest {manifest_url} JSON 解析失败: {exc}")
                data = {}
            manifests.append(
                {
                    "url": manifest_url,
                    "page": page_url,
                    "data": {
                        "name": sanitize_text(str(data.get("name") or ""), 200),
                        "short_name": sanitize_text(str(data.get("short_name") or ""), 200),
                        "description": sanitize_text(str(data.get("description") or ""), 400),
                        "start_url": sanitize_text(str(data.get("start_url") or ""), 400),
                        "display": sanitize_text(str(data.get("display") or ""), 80),
                    },
                }
            )
            ctx.mark_completed(key)
    ctx.log("info", f"manifest 下载完成：{len(manifests)} 个")
    return manifests
