"""JS 密钥静态模式匹配。仅匹配，不验证有效性；Finding.detail 只保存脱敏值。

完整匹配值仅存放在 Finding.full_value（进程内存），不写入原始输出、日志、会话或报告。
"""
from __future__ import annotations

import re
from typing import Any

from ...core.context import ReconContext
from ...core.model import Finding, sanitize_text
from ...report.redact import redact_value
from ..notes.common import load_pattern_defs, redact_snippet


def load_secret_patterns(app_cfg) -> list[dict[str, Any]]:
    data = app_cfg.load_yaml_rule("secret_patterns.yaml", {}) or {}
    items = data.get("patterns", []) if isinstance(data, dict) else []
    compiled: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or not item.get("regex"):
            continue
        try:
            rx = re.compile(str(item["regex"]), re.MULTILINE)
        except re.error:
            continue
        compiled.append(
            {
                "id": str(item.get("id") or item.get("name") or "secret"),
                "name": str(item.get("name") or item.get("id") or "密钥模式"),
                "regex": rx,
                "group": int(item.get("group", 0) or 0),
                "redaction": str(item.get("redaction") or "keep4"),
                "severity": str(item.get("severity") or "high"),
            }
        )
    return compiled


def _match_value(match: re.Match[str], group: int) -> str:
    try:
        if group and group <= (match.re.groups or 0):
            value = match.group(group)
            if value:
                return value
        return match.group(0)
    except (IndexError, KeyError, re.error):
        return match.group(0)


def scan_text(patterns: list[dict[str, Any]], text: str) -> dict[str, dict[str, Any]]:
    """返回按 pattern id 聚合的首次匹配、出现次数与脱敏值。"""
    results: dict[str, dict[str, Any]] = {}
    for pat in patterns:
        first: re.Match[str] | None = None
        count = 0
        first_value = ""
        for match in pat["regex"].finditer(text):
            value = _match_value(match, pat["group"])
            if not value or len(value) < 4:
                continue
            if first is None:
                first = match
                first_value = value
            count += 1
        if first is None:
            continue
        results[pat["id"]] = {
            "match": first,
            "value": first_value,
            "redacted": redact_value(first_value, pat["redaction"]),
            "count": count,
            "pattern": pat,
        }
    return results


def run(ctx: ReconContext) -> list[Finding]:
    js_files = ctx.data.get("js_files", [])
    patterns = load_secret_patterns(ctx.app_cfg)
    if not patterns:
        ctx.log("warning", "JS 密钥规则为空或无法加载")
        return []
    if not js_files:
        ctx.log("info", "JS 密钥匹配：没有已下载的 JS 文件")
        return []
    findings: list[Finding] = []
    all_defs = load_pattern_defs(ctx.app_cfg, include_secret=True, include_sensitive=True)
    total = 0
    for item in js_files:
        content = item.get("content") or ""
        js_url = item.get("url") or ""
        matches = scan_text(patterns, content)
        seen_values: set[str] = set()
        for _pid, info in matches.items():
            pat = info["pattern"]
            match = info["match"]
            value = info["value"]
            redacted = info["redacted"]
            # 同一密钥值被多个模式命中时只保留先加载（更具体）的模式。
            if value in seen_values:
                continue
            seen_values.add(value)
            line_no = content.count("\n", 0, match.start()) + 1
            # 证据只保留脱敏后的上下文片段；同时覆盖同一片段中的其他模式。
            snippet = redact_snippet(content, all_defs, match.start(), match.end(), context=70, limit=300)
            detail = (
                f"JS 密钥模式命中（仅模式匹配，未验证有效性）：{pat['name']}；脱敏值: {redacted}；"
                f"出现次数: {info['count']}；来源: {js_url}；首次位置: 第 {line_no} 行"
            )
            finding = Finding.create(
                target_id=ctx.target.id,
                category="js_secret",
                title=f"JS 密钥: {pat['name']} ({redacted})",
                detail=detail,
                source_module="secret_patterns",
                source_stage="js_analysis",
                confidence="high",
                evidence=f"{js_url}:{line_no} {snippet}",
                reproduce_cmd=f"echo '在已下载 JS 中按模式 {pat['name']} 静态复核（不验证密钥有效性）'",
                tags=["js_secret", f"pattern={pat['id']}", "redacted=1", f"occurrences={info['count']}"],
                severity=pat["severity"],
                content_key=f"{pat['id']}|{redacted}",
                full_value=value,
            )
            findings.append(finding)
            total += 1
    ctx.log("info", f"JS 密钥匹配完成：{total} 条命中（仅模式匹配，值已脱敏；不验证有效性）")
    return findings
