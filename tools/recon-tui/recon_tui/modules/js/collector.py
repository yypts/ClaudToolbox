"""同源 JS 收集器：只下载主页引用的同源脚本，单文件 ≤ 2 MB，最多 50 个。"""
from __future__ import annotations

from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.errors import ScopeViolation, StageCancelled
from ...core.model import Finding
from ..helpers import parse_html, same_origin, truncate_mid

MAX_JS_FILES = 50
MAX_JS_BYTES = 2 * 1024 * 1024


def _script_urls(page: dict) -> list[str]:
    parsed = parse_html(page.get("html") or "")
    base = page.get("final_url") or page.get("url") or ""
    urls: list[str] = []
    for script in parsed.get("scripts", []):
        src = (script.get("attrs", {}).get("src") or "").strip()
        if not src:
            continue
        if src.startswith(("data:", "blob:", "javascript:")):
            continue
        absolute = urljoin(base, src)
        if absolute.startswith(("http://", "https://")) and absolute not in urls:
            urls.append(absolute)
    return urls


def run(ctx: ReconContext) -> list[Finding]:
    js_files: list[dict] = ctx.data.setdefault("js_files", [])
    seen: set[str] = set()
    for page in ctx.data.get("pages", []):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 JS 收集")
        page_url = page.get("final_url") or page.get("url") or ""
        for js_url in _script_urls(page):
            if len(js_files) >= MAX_JS_FILES:
                ctx.log("warning", f"同源 JS 文件达到上限 {MAX_JS_FILES}，其余未下载")
                break
            if js_url in seen:
                continue
            if not same_origin(page_url, js_url):
                ctx.log("info", f"跳过跨源 JS（不下载）: {js_url}")
                continue
            seen.add(js_url)
            ctx.progress(f"下载 JS: {js_url}")
            try:
                resp = ctx.http.request(js_url, method="GET", body_limit=MAX_JS_BYTES)
            except ScopeViolation as exc:
                ctx.log("warning", f"范围校验拒绝 JS {js_url}: {exc.reason}")
                continue
            if resp.status != 200:
                ctx.log("info", f"JS {js_url} 返回 HTTP {resp.status}，跳过")
                continue
            if resp.blocked_redirect:
                ctx.log("warning", f"JS {js_url} 重定向超出范围，未跟随: {resp.blocked_redirect}")
                continue
            text = resp.text()
            if len(text) > MAX_JS_BYTES:
                text = text[:MAX_JS_BYTES]
            js_files.append(
                {
                    "url": js_url,
                    "page": page_url,
                    "content": text,
                    "size": len(resp.body),
                    "truncated": resp.truncated,
                    "content_type": resp.content_type,
                }
            )
            # 只保留元信息，不把 JS 全文写入原始输出（可能含有密钥）。
            ctx.raw(
                f"JS 下载 {js_url}",
                f"{resp.headers_text(redact_header=None).splitlines()[0] if resp.headers else ''}\n"
                f"Content-Type: {resp.content_type}\nSize: {len(resp.body)} bytes; "
                f"分析文本长度: {len(text)} chars; 截断: {'是' if resp.truncated else '否'}",
            )
            ctx.log("info", f"已下载同源 JS: {js_url} ({len(resp.body)} bytes)")
        if len(js_files) >= MAX_JS_FILES:
            break
    ctx.data["js_fetched"] = seen
    ctx.log("info", f"JS 收集完成：{len(js_files)} 个同源文件")
    return []
