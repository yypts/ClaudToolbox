"""敏感文件存在性探测（唯一会新增请求的 notes 子项）。

四重约束：authorized=True（require_authorized）→ 用户显式确认 → ScopeChecker → RateLimiter/预算。
只发送 HEAD（必要时 GET 且不读取响应体），命中后仅记录存在性，绝不读取内容。
"""
from __future__ import annotations

from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.errors import ScopeViolation, StageCancelled
from ...core.model import Finding
from ...core.safety import require_authorized
from ..helpers import origin_of


def _choose_base(ctx: ReconContext) -> str:
    # 优先使用显式目标 URL；其次使用已存活页面；最后退回主域 https。
    for u in ctx.target.urls:
        u = (u or "").strip()
        if u.startswith(("http://", "https://")):
            return origin_of(u) + "/" if not origin_of(u).endswith("/") else origin_of(u)
    for page in ctx.data.get("pages", []):
        final = str(page.get("final_url") or page.get("url") or "")
        if final.startswith(("http://", "https://")):
            return origin_of(final) + "/"
    domain = (ctx.target.primary_domain or "").strip().lower()
    if domain:
        return f"https://{domain}/"
    return ""


def _files(ctx: ReconContext) -> list[dict]:
    data = ctx.app_cfg.load_yaml_rule("sensitive_files.yaml", {}) or {}
    items = data.get("files", []) if isinstance(data, dict) else []
    return [item for item in items if isinstance(item, dict) and item.get("path")]


def _load_preview(ctx: ReconContext, base: str) -> list[dict]:
    preview = []
    for item in _files(ctx):
        path = str(item["path"]).lstrip("/")
        url = urljoin(base, path)
        # 预览也做范围检查，但不在确认前记录 blocked，避免用户取消时污染记录。
        if not ctx.scope.check(url, record=False).allowed:
            continue
        preview.append(
            {
                "path": path,
                "url": url,
                "severity": str(item.get("severity") or "medium"),
            }
        )
    return preview


def run(ctx: ReconContext) -> list[Finding]:
    require_authorized(ctx.target, "敏感文件探测")
    base = _choose_base(ctx)
    if not base:
        ctx.log("warning", "敏感文件探测：没有可用的目标基础 URL")
        return []
    preview = _load_preview(ctx, base)
    if not preview:
        ctx.log("info", "敏感文件探测：没有位于范围内的候选路径")
        return []
    if not ctx.confirm_sensitive(preview):
        ctx.log("info", f"用户未确认敏感文件探测，已跳过 {len(preview)} 个候选路径")
        return []
    findings: list[Finding] = []
    for item in preview:
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止敏感文件探测")
        url = item["url"]
        path = item["path"]
        key = "sensitive:" + url
        if ctx.completed().__contains__(key):
            continue
        ctx.progress(f"敏感文件探测: /{path}")
        try:
            resp = ctx.http.request(url, method="HEAD", read_body=False, body_limit=0, allow_redirects=False)
            method = "HEAD"
            if resp.status in {0, 405, 501}:
                # HEAD 不可用才降级 GET，且不读取响应体。
                resp = ctx.http.request(url, method="GET", read_body=False, body_limit=0, allow_redirects=False)
                method = "GET"
        except ScopeViolation as exc:
            ctx.log("warning", f"范围校验拒绝敏感文件探测 {url}: {exc.reason}")
            continue
        if resp.status == 0:
            ctx.log("warning", f"敏感文件探测失败 {url}: {resp.error or '无响应'}")
            continue
        ctx.mark_completed(key)
        if resp.status != 200:
            continue
        severity = item.get("severity") or "medium"
        detail = (
            f"HTTP 200；仅探测存在性，未读取内容；路径 /{path}；"
            f"请求方法 {method}。"
        )
        if path in {".env", ".git/HEAD", ".git/config"}:
            detail += " 命中敏感配置文件时仅记录存在性，不下载/不解析内容。"
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="sensitive_file",
                title=f"敏感文件存在: /{path}",
                detail=detail,
                source_module="sensitive_file_probe",
                source_stage="notes",
                confidence="high",
                evidence=f"{method} {url} -> HTTP 200（未读取响应体）",
                reproduce_cmd=f"curl -sS -I '{url}'  # 仅核实状态码，工具未读取文件内容",
                tags=[
                    "sensitive_file",
                    "existence-only",
                    "no-content-read",
                    f"kind={path}",
                    f"severity={severity}",
                ],
                severity=severity,
            )
        )
        ctx.log("warning", f"敏感文件存在（仅探测存在性）: /{path}")
        if path == ".git/HEAD":
            ctx.log("info", ".git/HEAD 命中：仅记录存在，不继续探测 .git/objects 等内容")
    ctx.log("info", f"敏感文件探测完成：{len(findings)} 个存在性命中（未读取任何内容）")
    return findings
