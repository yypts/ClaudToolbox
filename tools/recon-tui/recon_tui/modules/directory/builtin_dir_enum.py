"""目录发现降级模式：内置字典 + 用户字典 + robots.txt + JS 提取路径。

仅在用户显式确认降级后由编排器调用。使用统一 HttpClient，受范围、速率、预算约束；
不递归、不跟随重定向、不保存响应体。
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from ...core.context import ReconContext
from ...core.errors import BudgetExceeded, ScopeViolation, StageCancelled
from ...core.http_client import HttpClient
from ...core.model import Finding, sanitize_text
from ..helpers import origin_of, truncate_mid

MAX_CANDIDATES = 3000
GOOD_STATUSES = {200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 401, 403}


def _choose_base(ctx: ReconContext) -> str:
    # 显式目标 URL 优先；否则使用存活页面 origin；最后使用主域。
    for u in ctx.target.urls:
        u = (u or "").strip()
        if not u.startswith(("http://", "https://")):
            continue
        if ctx.scope.check(u, record=False).allowed:
            return u.rstrip("/")
    for page in ctx.data.get("pages", []):
        final = str(page.get("final_url") or page.get("url") or "")
        if final.startswith(("http://", "https://")) and ctx.scope.check(final, record=False).allowed:
            return origin_of(final)
    domain = (ctx.target.primary_domain or "").strip().lower()
    if domain:
        return f"https://{domain}"
    return ""


def _norm_candidate(raw: str, base: str) -> str:
    raw = (raw or "").strip()
    if not raw or raw.startswith(("#", "http://", "https://", "data:", "javascript:")):
        return ""
    if "{{" in raw or "}}" in raw or "${" in raw:
        return ""
    # JS 端点/robots 可能是完整 URL；仅保留与 base 同源的路径。
    if raw.startswith("/"):
        path = raw
    elif "/" in raw:
        path = "/" + raw.lstrip("/")
    else:
        path = "/" + raw
    return path


def _js_endpoint_paths(ctx: ReconContext) -> list[str]:
    base_origin = ""
    # 延迟计算，避免循环依赖
    base = _choose_base(ctx)
    if base:
        base_origin = origin_of(base)
    out: list[str] = []
    for value in ctx.data.get("js_endpoint_values") or set():
        value = str(value).strip()
        if not value:
            continue
        if value.startswith(("http://", "https://")):
            try:
                sp = urlsplit(value)
            except ValueError:
                continue
            if f"{sp.scheme}://{sp.netloc}" != base_origin:
                continue
            path = sp.path or "/"
            if sp.query:
                path += "?" + sp.query
            out.append(path)
        else:
            out.append(value)
    return out


def _candidates(ctx: ReconContext, base: str) -> list[tuple[str, str]]:
    path = ctx.app_cfg.wordlist_path("dirsearch_wordlist.txt", override=ctx.app_cfg.wordlist)
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        ctx.log("error", f"内置字典读取失败: {exc}")
        return []
    candidates: dict[str, str] = {}
    for line in lines:
        value = line.strip()
        if not value or value.startswith("#") or "{{" in value or "}}" in value:
            continue
        norm = _norm_candidate(value, base)
        if norm and norm not in candidates:
            candidates[norm] = "内置字典"
    # 用户额外字典：仅追加，不覆盖内置候选；仅在显式降级模式中使用。
    extra = ctx.app_cfg.extra_wordlist
    if extra:
        try:
            extra_lines = Path(extra).expanduser().read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            ctx.log("warning", f"用户目录字典读取失败（已忽略）: {exc}")
            extra_lines = []
        for line in extra_lines:
            value = line.strip()
            if not value or value.startswith("#") or "{{" in value or "}}" in value:
                continue
            norm = _norm_candidate(value, base)
            if norm and norm not in candidates:
                candidates[norm] = "用户字典"
    # robots.txt Disallow 路径
    for full in ctx.data.get("robots_disallow", []):
        try:
            sp = urlsplit(str(full))
        except ValueError:
            continue
        path2 = sp.path or "/"
        if sp.query:
            path2 += "?" + sp.query
        if path2 and path2 not in candidates:
            candidates[path2] = "robots.txt"
    # JS 端点路径
    for path3 in _js_endpoint_paths(ctx):
        norm = _norm_candidate(path3, base)
        if norm and norm not in candidates:
            candidates[norm] = "JS 端点"
    items = list(candidates.items())
    if len(items) > MAX_CANDIDATES:
        ctx.log("warning", f"降级目录发现候选超过 {MAX_CANDIDATES} 个，其余已截断")
        items = items[:MAX_CANDIDATES]
    return items


def run(ctx: ReconContext) -> list[Finding]:
    base = _choose_base(ctx)
    if not base:
        ctx.log("warning", "目录发现降级模式：没有可用的目标基础 URL")
        return []
    ctx.log("warning", "目录发现降级模式已启用：使用内置字典（用户显式确认）")
    candidates = _candidates(ctx, base)
    findings: list[Finding] = []
    completed = ctx.completed()
    allowed: list[tuple[str, str, str]] = []
    blocked_count = 0
    for path, source in candidates:
        url = urljoin(base + "/", path.lstrip("/"))
        if not ctx.scope.check(url, record=True).allowed:
            blocked_count += 1
            continue
        if "directory:" + url in completed:
            continue
        allowed.append((path, source, url))
    if blocked_count:
        ctx.log("warning", f"范围校验拒绝了 {blocked_count} 个降级目录候选，未发起请求")
    total = len(allowed)
    done = 0
    if total == 0:
        ctx.log("info", "目录发现降级模式：没有待探测候选")
        return []
    workers = max(1, min(int(ctx.cfg.max_concurrency), 20))

    def probe(path: str, source: str, url: str):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止")
        resp = ctx.http.request(url, method="GET", read_body=False, body_limit=0, allow_redirects=False)
        return path, source, url, resp

    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dir-fallback")
    futures = {}
    cancelled = False
    budget_exc: BudgetExceeded | None = None
    try:
        for path, source, url in allowed:
            if ctx.cancel_event.is_set():
                cancelled = True
                break
            futures[executor.submit(probe, path, source, url)] = (path, source, url)
        for future in as_completed(futures):
            path, source, url = futures[future]
            try:
                _p, _s, _u, resp = future.result()
            except StageCancelled:
                cancelled = True
                break
            except BudgetExceeded as exc:
                budget_exc = exc
                cancelled = True
                break
            except ScopeViolation as exc:
                ctx.log("warning", f"范围校验拒绝目录请求 {url}: {exc.reason}")
                continue
            except Exception as exc:
                ctx.log("warning", f"目录探测失败 {url}: {type(exc).__name__}: {exc}")
                continue
            done += 1
            if resp.status == 0:
                ctx.log("warning", f"目录探测失败 {url}: {resp.error or '无响应'}")
                # 失败不标记完成，恢复时可重试。
            else:
                ctx.mark_completed("directory:" + url)
                if resp.status in GOOD_STATUSES:
                    length = len(resp.body) if resp.body else resp.header("Content-Length", "-")
                    if resp.truncated or resp.header("Content-Length", ""):
                        length = resp.header("Content-Length", str(length))
                    location = resp.header("Location", "")
                    detail = (
                        f"URL: {url}；状态码: {resp.status}；长度: {length or '-'}"
                        + (f"；重定向: {location}" if location else "")
                        + f"；来源: {source}（目录发现降级模式）"
                    )
                    _pf = Finding.create(
                            target_id=ctx.target.id,
                            category="path",
                            title=url,
                            detail=sanitize_text(detail, 1200),
                            source_module="builtin_dir_enum",
                            source_stage="directory",
                            confidence="high" if resp.status in {200, 201, 202, 203, 204, 206, 401, 403} else "medium",
                            evidence=sanitize_text(resp.headers_text(redact_header=HttpClient.redact_header), 1200),
                            reproduce_cmd=f"curl -sS -I '{url}'",
                            tags=[
                                "directory",
                                "builtin_dir_enum",
                                "降级模式",
                                f"status={resp.status}",
                                f"length={length or '-'}",
                                f"source={source}",
                            ],
                            severity="info",
                        )
                    findings.append(_pf)
                    ctx.add(_pf)
                    ctx.raw(f"降级目录命中 {url}", truncate_mid(resp.headers_text(redact_header=HttpClient.redact_header), 4000))
            if done % 10 == 0 or done == total:
                ctx.progress(f"降级目录发现: {done}/{total}（命中 {len(findings)}）", done, total)
            if ctx.cancel_event.is_set():
                cancelled = True
                break
    finally:
        for f in futures:
            f.cancel()
        executor.shutdown(wait=True, cancel_futures=True)
    if budget_exc is not None:
        raise budget_exc
    if cancelled or ctx.cancel_event.is_set():
        raise StageCancelled("用户已中止目录发现降级模式")
    ctx.progress(f"降级目录发现: {done}/{total}（命中 {len(findings)}）", done, total)
    ctx.log("info", f"目录发现降级模式完成：候选 {total}，命中 {len(findings)}")
    return findings
