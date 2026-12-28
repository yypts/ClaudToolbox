"""备注类 Finding 的跨来源去重、出现次数统计与来源位置合并。"""
from __future__ import annotations

from ...core.context import ReconContext
from ...core.model import Finding
from .common import aggregate_trailer, build_aggregate_tail, normalize_space

AGGREGATE_CATEGORIES = {
    "page_comment",
    "html_comment",
    "js_comment",
    "dev_marker",
    "meta_info",
    "hidden_field",
    "data_attr",
    "inline_config",
    "header_note",
    "sensitive_pattern",
    "error_leak",
}

_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _max_rank(current: str, new: str, rank: dict[str, int]) -> str:
    return new if rank.get(new, 0) > rank.get(current, 0) else current


def aggregate(findings: list[Finding]) -> list[Finding]:
    groups: dict[tuple[str, str], list[Finding]] = {}
    order: list[tuple[str, str]] = []
    passthrough: list[Finding] = []
    for f in findings:
        if f.category not in AGGREGATE_CATEGORIES:
            passthrough.append(f)
            continue
        key_text = f.content_key or f"{f.category}|{f.title}|{normalize_space(f.detail)}"
        key = (f.category, key_text)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged: list[Finding] = []
    for key in order:
        group = groups[key]
        first = group[0]
        base_detail = aggregate_trailer(first.detail)[0]
        occurrences = 0
        locations: list[str] = []
        modules: list[str] = []
        evidence_parts: list[str] = []
        tags: list[str] = []
        full_value = None
        confidence = "low"
        severity = "info"
        for f in group:
            occurrences += max(1, int(f.occurrences or 1))
            for loc in f.locations:
                if loc and loc not in locations:
                    locations.append(loc)
            if f.source_module and f.source_module not in modules:
                modules.append(f.source_module)
            ev = (f.evidence or "").strip()
            if ev and ev not in evidence_parts:
                evidence_parts.append(ev)
            for tag in f.tags:
                if tag not in tags:
                    tags.append(tag)
            if full_value is None and f.full_value is not None:
                full_value = f.full_value
            confidence = _max_rank(confidence, f.confidence, _CONF_RANK)
            severity = _max_rank(severity, f.severity, _SEV_RANK)
        # 合并证据，限制长度，避免报告膨胀。
        evidence = "\n".join(evidence_parts)
        if len(evidence) > 3000:
            evidence = evidence[:2980] + "\n...[证据已截断，更多见原始输出]"
        detail = base_detail + build_aggregate_tail(occurrences, locations, modules)
        merged.append(
            Finding(
                id=first.id,
                target_id=first.target_id,
                category=first.category,
                title=first.title,
                detail=detail,
                source_module=first.source_module,
                source_stage=first.source_stage,
                confidence=confidence,
                evidence=evidence,
                reproduce_cmd=first.reproduce_cmd,
                tags=tags[:40],
                discovered_at=first.discovered_at,
                severity=severity,
                content_key=first.content_key,
                occurrences=occurrences,
                locations=locations,
                full_value=full_value,
            )
        )
    # 保持原有相对顺序：按首次出现位置重建。
    result: list[Finding] = []
    merged_by_id = {f.id: f for f in merged}
    emitted: set[str] = set()
    for f in findings:
        if f.category in AGGREGATE_CATEGORIES:
            group_key = (f.category, f.content_key or f"{f.category}|{f.title}|{normalize_space(f.detail)}")
            # 找到该组对应的 merged 项（使用首个 id）。
            if group_key not in groups:
                continue
            first_id = groups[group_key][0].id
            if first_id in emitted:
                continue
            emitted.add(first_id)
            result.append(merged_by_id[first_id])
        else:
            result.append(f)
    return result


def run(ctx: ReconContext) -> list[Finding]:
    result = aggregate(ctx.findings)
    before = len(ctx.findings)
    ctx.findings = result
    ctx.log("info", f"备注聚合去重：{before} 条 → {len(result)} 条（合并重复来源，保留出现次数与位置）")
    return result
