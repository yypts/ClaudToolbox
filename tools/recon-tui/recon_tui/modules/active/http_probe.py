"""HTTP 存活探测：HEAD 优先，必要时降级 GET；采集标题、响应头与错误页片段。"""
from __future__ import annotations

from urllib.parse import urlsplit

from ...core.context import ReconContext
from ...core.errors import AuthorizationError, ScopeViolation, StageCancelled
from ...core.http_client import HttpClient, HttpResponse
from ...core.model import Finding, sanitize_text
from ..helpers import extract_title, parse_html

MAX_BASE_URLS = 300
HTML_LIMIT = 65_536
ERROR_LIMIT = 8_192


def _explicit_urls(ctx: ReconContext) -> list[str]:
    """目标显式 URL（即使范围外也交给 ScopeChecker 处理并记录 blocked）。"""
    urls: list[str] = []
    for raw in ctx.target.urls:
        u = (raw or "").strip()
        if not u:
            continue
        if not urlsplit(u).scheme:
            u = "https://" + u
        if u not in urls:
            urls.append(u)
    return urls


def _candidate_urls(ctx: ReconContext) -> list[str]:
    urls = _explicit_urls(ctx)
    seen = set(urls)

    def add(u: str, *, from_target: bool = False) -> None:
        if not u or u in seen or len(urls) >= MAX_BASE_URLS:
            return
        # 非显式目标 URL 只有在主机位于范围内时才生成探测 URL。
        if not from_target and not ctx.scope.check_host(urlsplit(u).hostname or "", record=False).allowed:
            return
        seen.add(u)
        urls.append(u)

    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if domain:
        add(f"https://{domain}/")
        add(f"http://{domain}/")
    names = ctx.all_domain_names()
    for name in names:
        if name == domain:
            continue
        add(f"https://{name}/")
        add(f"http://{name}/")
        if len(urls) >= MAX_BASE_URLS:
            ctx.log("warning", f"待探测基础 URL 超过 {MAX_BASE_URLS} 个，后续域名已截断")
            break
    return urls


def _is_html(resp: HttpResponse) -> bool:
    ctype = resp.content_type.lower()
    if "html" in ctype or "xhtml" in ctype:
        return True
    if not ctype:
        return True
    return False


def _headers_summary(resp: HttpResponse) -> str:
    wanted = [
        "Server",
        "X-Powered-By",
        "Content-Type",
        "Content-Length",
        "Location",
        "Via",
        "X-Cache",
    ]
    parts = []
    for name in wanted:
        value = resp.header(name)
        if value:
            parts.append(f"{name}: {sanitize_text(value, 240)}")
    return "; ".join(parts)


def _merge_response(head: HttpResponse, get: HttpResponse | None) -> HttpResponse:
    if get is None:
        return head
    # HEAD 成功但 GET 失败时保留 HEAD 的状态；GET 状态码为 0 时同样保留。
    if get.status == 0 and head.status:
        return head
    return get


def run(ctx: ReconContext) -> list[Finding]:
    findings: list[Finding] = []
    pages = ctx.data.setdefault("pages", [])
    for base in _candidate_urls(ctx):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 HTTP 探测")
        if base in ctx.completed():
            continue
        ctx.progress(f"HTTP 探测: {base}")
        try:
            head = ctx.http.request(base, method="HEAD", read_body=False, body_limit=0)
        except ScopeViolation as exc:
            ctx.log("warning", f"范围校验拒绝 HTTP 探测 {base}: {exc.reason}")
            continue
        except AuthorizationError:
            raise
        except StageCancelled:
            raise
        get: HttpResponse | None = None
        if head.status == 0:
            # HEAD 不可用（网络错误、连接关闭等）时降级 GET 一次。
            get = ctx.http.request(base, method="GET", body_limit=HTML_LIMIT)
        elif head.status >= 400 or head.status in {405, 501}:
            limit = ERROR_LIMIT if head.status >= 400 else HTML_LIMIT
            get = ctx.http.request(base, method="GET", body_limit=limit)
        elif head.blocked_redirect is None and _is_html(head) and not head.blocked_redirect:
            # 需要标题、meta、JS 引用等页面信息。
            get = ctx.http.request(base, method="GET", body_limit=HTML_LIMIT)
        resp = _merge_response(head, get)
        if resp.status == 0:
            ctx.log("warning", f"HTTP 探测失败 {base}: {resp.error or '无响应'}")
            ctx.raw(f"HTTP 探测失败 {base}", resp.headers_text(redact_header=HttpClient.redact_header))
            continue

        html = ""
        if get is not None and get.status != 0 and get.body:
            ctype = resp.content_type.lower()
            if not ctype or "html" in ctype or "text/" in ctype or "xml" in ctype or "javascript" in ctype:
                html = get.text()
                parsed = parse_html(html)
                if resp.status >= 400:
                    # 错误页仅保留前 8KB 供错误特征分析；不保留完整页面。
                    html = html[:ERROR_LIMIT]
        title = extract_title(html)
        final_url = resp.url or base
        redirects = resp.redirects or []
        blocked_text = ""
        if resp.blocked_redirect:
            blocked_text = f"；重定向目标超出范围: {resp.blocked_redirect}（{resp.blocked_reason}）"
        detail_parts = [
            f"HTTP {resp.status} {resp.reason or ''}".strip(),
            f"最终 URL: {final_url}",
        ]
        if title:
            detail_parts.append(f"标题: {title}")
        elif html:
            detail_parts.append("标题: （未提供）")
        hsum = _headers_summary(resp)
        if hsum:
            detail_parts.append(hsum)
        if redirects:
            chain = " -> ".join(f"{r.get('from')} [{r.get('status')}]" for r in redirects)
            detail_parts.append(f"重定向链: {chain} -> {final_url}")
        detail = "；".join(detail_parts) + blocked_text
        evidence_headers = resp.headers_text(redact_header=HttpClient.redact_header)
        _finding = Finding.create(
                target_id=ctx.target.id,
                category="http_service",
                title=f"HTTP {resp.status}: {final_url}",
                detail=sanitize_text(detail, 3000),
                source_module="http_probe",
                source_stage="active",
                confidence="high" if resp.status != 0 else "low",
                evidence=sanitize_text(evidence_headers, 3000),
                reproduce_cmd=f"curl -sS -I --max-time {ctx.cfg.request_timeout} '{base}'",
                tags=[
                    "kind=http_service",
                    f"status={resp.status}",
                    f"final_url={final_url}",
                    "blocked_redirect=1" if resp.blocked_redirect else "blocked_redirect=0",
                ],
                severity="low" if resp.status >= 500 else "info",
            )
        findings.append(_finding)
        ctx.add(_finding)
        ctx.raw(
            f"HTTP {resp.status} {base}",
            resp.headers_text(redact_header=HttpClient.redact_header),
        )
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止 HTTP 探测")
        ctx.mark_completed(base)

        # 保存页面分析所需的最小数据：响应头与有限 HTML 文本，不保存完整响应体。
        page = {
            "url": base,
            "final_url": final_url,
            "status": resp.status,
            "headers": list(resp.headers),
            "html": html,
            "title": title,
            "redirects": redirects,
            "blocked_redirect": resp.blocked_redirect,
            "blocked_reason": resp.blocked_reason,
            "method": "GET" if get is not None and get.status != 0 else "HEAD",
        }
        pages.append(page)
        values = ctx.data.setdefault("live_urls", [])
        if final_url not in values:
            values.append(final_url)
    ctx.log("info", f"HTTP 探测完成：生成 {len(findings)} 条存活服务 Finding，页面数据 {len(pages)} 条")
    return findings
