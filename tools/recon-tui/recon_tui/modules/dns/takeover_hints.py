"""子域接管线索：仅静态比对 CNAME，不自动访问目标。"""
from __future__ import annotations

import re

from ...core.context import ReconContext
from ...core.model import Finding


def _load_patterns(ctx: ReconContext) -> list[tuple[re.Pattern[str], str]]:
    data = ctx.app_cfg.load_yaml_rule("takeover_patterns.yaml", {}) or {}
    patterns: list[tuple[re.Pattern[str], str]] = []
    for item in data.get("patterns", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict) or not item.get("pattern"):
            continue
        try:
            patterns.append((re.compile(str(item["pattern"])), str(item.get("service") or "未知服务")))
        except re.error:
            continue
    return patterns


def run(ctx: ReconContext) -> list[Finding]:
    cname_map: dict[str, list[str]] = ctx.data.get("cname_map", {}) if isinstance(ctx.data.get("cname_map"), dict) else {}
    # 从已有 Finding 的 cname 标签中补充（例如重跑时字典命中被跳过）。
    for finding in ctx.prior_findings + ctx.findings:
        if finding.category != "domain":
            continue
        name = finding.title.strip().lower().rstrip(".")
        for tag in finding.tags:
            if tag.startswith("cname="):
                cname = tag.split("=", 1)[1].lower().rstrip(".")
                if cname and cname not in cname_map.setdefault(name, []):
                    cname_map[name].append(cname)
    patterns = _load_patterns(ctx)
    if not patterns:
        ctx.log("warning", "接管线索规则为空或无法加载")
        return []
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for name, cnames in cname_map.items():
        for cname in cnames:
            cname = cname.lower().rstrip(".")
            for regex, service in patterns:
                if regex.search(cname) and (name, cname) not in seen:
                    seen.add((name, cname))
                    findings.append(
                        Finding.create(
                            target_id=ctx.target.id,
                            category="domain",
                            title=name,
                            detail=(
                                f"接管线索：CNAME 指向 {cname}（{service}）。"
                                "仅为低置信度静态提示，未自动访问目标，也不证明存在可接管漏洞。"
                            ),
                            source_module="takeover_hints",
                            source_stage="dns_enum",
                            confidence="low",
                            evidence=f"{name} CNAME {cname} -> {service}",
                            reproduce_cmd=f"dig {name} CNAME +short",
                            tags=["takeover", f"service={service}", f"cname={cname}", "source=规则匹配"],
                            severity="low",
                        )
                    )
                    break
    if findings:
        ctx.log("warning", f"发现 {len(findings)} 条子域接管线索（低置信度，需人工核实）")
    else:
        ctx.log("info", "未发现匹配规则的 CNAME 接管线索")
    return findings
