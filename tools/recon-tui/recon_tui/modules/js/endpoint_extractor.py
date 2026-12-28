"""JS 静态端点提取：fetch/axios/XHR/WebSocket/jQuery/路由/路径字符串去重。不访问端点。"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text

_ENDPOINT_PATTERNS: list[tuple[str, bool, re.Pattern[str]]] = [
    ("fetch", True, re.compile(r"""\bfetch\s*\(\s*['"`]([^'"`\s<>]{1,500})['"`]""")),
    (
        "axios",
        True,
        re.compile(r"""\baxios(?:\s*\.\s*(?:get|post|put|delete|patch|head|options|request))?\s*\(\s*['"`]([^'"`\s<>]{1,500})['"`]"""),
    ),
    ("xhr", True, re.compile(r"""\.open\s*\(\s*['"`][A-Za-z]+['"`]\s*,\s*['"`]([^'"`\s<>]{1,500})['"`]""")),
    ("websocket", True, re.compile(r"""new\s+WebSocket\s*\(\s*['"`]([^'"`\s<>]{1,500})['"`]""")),
    (
        "jquery.ajax",
        True,
        re.compile(r"""\$\s*\.\s*ajax\s*\(\s*\{[^{}]{0,400}?\burl\s*:\s*['"`]([^'"`\s<>]{1,500})['"`]""", re.DOTALL),
    ),
    ("url-var", False, re.compile(r"""\b(?:url|pathname)\s*[:=]\s*['"`]([^'"`\s<>]{1,500})['"`]""", re.IGNORECASE)),
    (
        "api-base",
        False,
        re.compile(r"""\b(?:API_BASE|BASE_URL|API_URL|API_ENDPOINT|apiBase|baseURL)\s*[:=]\s*['"`]([^'"`\s<>]{1,500})['"`]"""),
    ),
    (
        "path-string",
        False,
        re.compile(
            r"""['"`](/(?:api|v\d+|internal|admin|graphql|rest|auth|oauth|user|users|upload|uploads|assets?|static|config|debug|login|logout|register|me|health|actuator|swagger|docs|search|profile|settings|orders?|payments?|files?|download|export|import|webhooks?)(?:[/?#][^'"`\s<>]{0,300})?)['"`]""",
            re.IGNORECASE,
        ),
    ),
]

_SKIP_VALUES = {"", "/", "#", "//", "http://", "https://"}
_SKIP_PREFIXES = ("data:", "blob:", "javascript:", "mailto:", "tel:", "#")


def _accept(value: str) -> bool:
    value = value.strip()
    if value in _SKIP_VALUES or len(value) < 2:
        return False
    low = value.lower()
    if low.startswith(_SKIP_PREFIXES):
        return False
    if "${" in value or "{{" in value:
        return False
    if value.startswith("/") or value.startswith(("http://", "https://")):
        return True
    # 相对路径：至少包含可辨认路径分隔符。
    return "/" in value or "." in value


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, index: int, length: int, limit: int = 220) -> str:
    start = max(0, index - 70)
    end = min(len(text), index + max(length, 80) + 70)
    return sanitize_text(" ".join(text[start:end].split()), limit)


def run(ctx: ReconContext) -> list[Finding]:
    js_files = ctx.data.get("js_files", [])
    if not js_files:
        ctx.log("info", "JS 端点提取：没有已下载的 JS 文件")
        ctx.data["js_endpoint_values"] = set()
        return []
    found: dict[str, dict] = {}
    for item in js_files:
        text = item.get("content") or ""
        js_url = item.get("url") or ""
        for kind, strong, rx in _ENDPOINT_PATTERNS:
            for match in rx.finditer(text):
                value = (match.group(1) or "").strip()
                if not _accept(value):
                    continue
                entry = found.setdefault(
                    value,
                    {"kinds": set(), "files": [], "snippets": [], "strong": False, "count": 0},
                )
                entry["kinds"].add(kind)
                entry["strong"] = entry["strong"] or strong
                entry["count"] += 1
                if js_url not in entry["files"]:
                    entry["files"].append(js_url)
                if len(entry["snippets"]) < 3:
                    entry["snippets"].append(f"{js_url}:{_line_of(text, match.start())} {_snippet(text, match.start(), len(match.group(0)))}")
    findings: list[Finding] = []
    for value in sorted(found):
        entry = found[value]
        confidence = "high" if entry["strong"] else "medium"
        detail = (
            f"JS 静态提取端点（未请求）：来源类型={', '.join(sorted(entry['kinds']))}；"
            f"出现 {entry['count']} 次；来源文件 {len(entry['files'])} 个：{', '.join(entry['files'][:5])}"
        )
        evidence = "\n".join(entry["snippets"])[:1500]
        absolute = value.startswith(("http://", "https://"))
        repro = (
            f"curl -sS -I '{value}'"
            if absolute
            else f"echo '将 <target-origin> 替换为已授权目标后: curl -sS -I <target-origin>{value}'"
        )
        findings.append(
            Finding.create(
                target_id=ctx.target.id,
                category="js_endpoint",
                title=value[:500],
                detail=sanitize_text(detail, 2500),
                source_module="endpoint_extractor",
                source_stage="js_analysis",
                confidence=confidence,
                evidence=evidence,
                reproduce_cmd=repro,
                tags=["js", "kind=js_endpoint", f"extract={'strong' if entry['strong'] else 'weak'}", f"occurrences={entry['count']}"],
                severity="info",
            )
        )
    ctx.data["js_endpoint_values"] = set(found.keys())
    ctx.log("info", f"JS 端点提取完成：{len(findings)} 个去重端点")
    return findings
