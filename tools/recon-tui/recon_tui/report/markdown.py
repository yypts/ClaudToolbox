"""Markdown 报告生成：按类别分组，默认脱敏；完整导出必须由 UI 二次确认。"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from ..core.model import CATEGORIES, Finding, Target, sanitize_text


def _md_inline(value: str) -> str:
    return sanitize_text(" ".join(str(value or "").split()), 1200).replace("`", "'")


def _fence(text: str) -> str:
    text = str(text or "")
    return "````\n" + text + "\n````" if "```" in text else "```\n" + text + "\n```"


def _finding_block(index: int, f: Finding, include_full: bool) -> str:
    lines = [f"### {index}. {sanitize_text(f.title, 300)}", ""]
    lines.append(
        f"- 类别: `{f.category}` · 置信度: **{f.confidence}** · 严重度: **{f.severity}** · "
        f"来源: `{f.source_module}` / `{f.source_stage}`"
    )
    if f.occurrences > 1 or f.locations:
        lines.append(f"- 出现次数: {f.occurrences}" + (f" · 位置: {', '.join(f.locations[:12])}" if f.locations else ""))
    if f.detail:
        lines += ["", "**详情**", "", str(f.detail)]
    if f.evidence:
        lines += ["", "**证据（脱敏）**", "", _fence(str(f.evidence))]
    if include_full and f.full_value is not None:
        lines += [
            "",
            "**完整值（用户二次确认后导出）**",
            "",
            _fence(str(f.full_value)),
            "",
            "> 完整值可能为凭据/敏感信息，请仅在授权范围内保管与使用。",
        ]
    if f.reproduce_cmd:
        lines += ["", "**复现命令骨架**", "", _fence(str(f.reproduce_cmd))]
    if f.tags:
        lines += ["", f"标签: {', '.join(f'`{t}`' for t in f.tags[:30])}"]
    return "\n".join(lines)


def build_report(target: Target | None, findings: list[Finding], *, include_full: bool = False) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    target_name = target.name if target else "(未选择)"
    domain = target.primary_domain if target else ""
    authorized = bool(target and target.authorized and (target.authorization_note or "").strip())
    auth_text = "已授权" if authorized else "未授权"
    note = (target.authorization_note if target else "") or "-"
    in_scope = ", ".join(target.in_scope) if target and target.in_scope else "未设置"
    out_scope = ", ".join(target.out_of_scope) if target and target.out_of_scope else "-"
    lines = [
        "# recon-tui 侦察报告",
        "",
        "> **仅限授权测试**：本报告由 recon-tui 在用户明确授权的范围内生成。禁止对未授权目标使用。",
        "> 工具只进行信息收集与证据聚合，不进行漏洞利用，不保证发现内容完整或准确。",
        "",
        "## 基本信息",
        "",
        f"- 目标名称: {target_name}",
        f"- 主域名: {domain or '-'}",
        f"- 授权状态: {auth_text}",
        f"- 授权说明: {note}",
        f"- in_scope: {in_scope}",
        f"- out_of_scope: {out_scope}",
        f"- 生成时间 (UTC): {now}",
        f"- 发现总数: {len(findings)}",
        f"- 导出模式: {'完整（含用户确认的完整值）' if include_full else '默认脱敏'}",
        "",
    ]
    if include_full:
        lines += [
            "> ⚠️ 本报告选择了“导出完整”，可能包含完整密钥/凭据/敏感值；请仅在授权范围内妥善保管。",
            "",
        ]
    if not findings:
        lines += ["## 发现", "", "当前会话暂无 Finding。", ""]
        return "\n".join(lines)

    counts = Counter(f.category for f in findings)
    lines += [
        "## 类别统计",
        "",
        "| 类别 | 数量 |",
        "| --- | ---: |",
    ]
    for cat in CATEGORIES:
        if counts.get(cat):
            lines.append(f"| {cat} | {counts[cat]} |")
    for cat, count in sorted(counts.items()):
        if cat not in CATEGORIES:
            lines.append(f"| {cat} | {count} |")
    lines.append("")

    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[f.category].append(f)
    ordered = [c for c in CATEGORIES if grouped.get(c)] + sorted(c for c in grouped if c not in CATEGORIES)
    for cat in ordered:
        items = grouped[cat]
        lines += [f"## {cat}（{len(items)}）", ""]
        for idx, f in enumerate(items, 1):
            lines.append(_finding_block(idx, f, include_full))
            lines.append("")
    lines += [
        "---",
        "",
        "## 免责声明",
        "",
        "- 本报告仅用于授权安全测试与防御性核查。",
        "- 敏感模式/密钥命中仅基于静态模式匹配，未验证有效性，可能误报；请人工复核。",
        "- 报告默认脱敏；完整值仅在用户二次确认后包含。",
        "- 工具未执行 JavaScript，未发送漏洞 payload，未进行暴力破解或规避检测。",
        "- 备注/错误页/历史数据等可能不完整；请结合人工审计。",
        "",
    ]
    return "\n".join(lines)
