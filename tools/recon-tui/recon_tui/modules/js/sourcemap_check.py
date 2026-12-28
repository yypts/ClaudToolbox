"""Source Map 引用检测（只提示，不下载 .map，不执行 JS）。"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text

_SM_RE = re.compile(
    r"""(?://[#@]\s*sourceMappingURL=([^\s'"`]+)|/\*[#@]\s*sourceMappingURL=([^\s*]+?)\s*\*/)"""
)


def run(ctx: ReconContext) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for item in ctx.data.get("js_files", []):
        js_url = item.get("url") or ""
        content = item.get("content") or ""
        for match in _SM_RE.finditer(content):
            raw_ref = (match.group(1) or match.group(2) or "").strip()
            if not raw_ref:
                continue
            absolute = urljoin(js_url, raw_ref)
            if (js_url, absolute) in seen:
                continue
            seen.add((js_url, absolute))
            line_no = content.count("\n", 0, match.start()) + 1
            findings.append(
                Finding.create(
                    target_id=ctx.target.id,
                    category="js_endpoint",
                    title=f"Source Map 引用: {raw_ref[:300]}",
                    detail=(
                        f"检测到 Source Map 引用（sourceMappingURL）；本工具不下载 .map 文件，"
                        f"也不执行 JS。可能暴露源码，请人工核实。来源: {js_url} 第 {line_no} 行；解析地址: {absolute}"
                    ),
                    source_module="sourcemap_check",
                    source_stage="js_analysis",
                    confidence="high",
                    evidence=sanitize_text(match.group(0), 400),
                    reproduce_cmd=f"curl -sS -I '{absolute}'  # 仅建议的核实命令，工具不会自动下载",
                    tags=["sourcemap", "kind=sourcemap", "no-download"],
                    severity="low",
                )
            )
    ctx.log("info", f"Source Map 检测完成：{len(findings)} 个引用")
    return findings
