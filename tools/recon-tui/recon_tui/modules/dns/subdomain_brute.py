"""子域名字典枚举（受范围、速率、预算与并发上限约束）。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from ...core.context import ReconContext
from ...core.errors import StageCancelled
from ...core.model import Finding

DEFAULT_MAX_WORKERS = 20


def _candidate(domain: str, entry: str) -> str:
    entry = entry.strip().strip(".")
    if not entry:
        return ""
    lower = entry.lower()
    if lower == domain:
        return lower
    if lower.endswith("." + domain):
        return lower
    return f"{lower}.{domain}"


def run(ctx: ReconContext) -> list[Finding]:
    domain = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    path = ctx.app_cfg.wordlist_path("subdomains_top5000.txt", override=ctx.app_cfg.subdomain_wordlist)
    try:
        entries = [
            line.strip()
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip() and not line.strip().startswith("#") and "{{" not in line and "}}" not in line
        ]
    except OSError as exc:
        ctx.log("error", f"子域字典读取失败: {exc}")
        return []
    candidates: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        name = _candidate(domain, entry)
        if name and name not in seen:
            seen.add(name)
            candidates.append(name)

    findings: list[Finding] = []
    cname_map = ctx.data.setdefault("cname_map", {})
    completed = ctx.completed()

    # 先做泛解析检测，再决定字典命中的置信度。
    ctx.progress("泛解析检测")
    wildcard = ctx.dns.wildcard_probe(domain)
    wildcard_hit = wildcard.hit
    if wildcard.error:
        ctx.log("warning", f"泛解析检测查询失败: {wildcard.error}")
    if wildcard_hit:
        values = ", ".join(wildcard.values)
        ctx.log("warning", f"目标存在泛解析：随机子域解析到 {values}，字典枚举结果置信度降级为 low")
        _wf = Finding.create(
                target_id=ctx.target.id,
                category="dns_record",
                title="泛解析检测",
                detail=f"目标存在泛解析：随机子域 {wildcard.name} 解析到 {values}；字典枚举结果已降级为 low。",
                source_module="subdomain_brute",
                source_stage="dns_enum",
                confidence="high",
                evidence=f"{wildcard.name} -> {values}",
                reproduce_cmd=f"dig {wildcard.name} A +short",
                tags=["wildcard", f"wildcard_name={wildcard.name}", f"wildcard_values={values}"],
                severity="low",
            )
        findings.append(_wf)
        ctx.add(_wf)
    else:
        ctx.log("info", "泛解析检测：未发现泛解析")

    # 先做范围过滤：范围外的候选项不发起 DNS 查询，直接记录 blocked。
    allowed_candidates: list[str] = []
    blocked = 0
    for name in candidates:
        if ctx.cancel_event.is_set():
            break
        if ctx.scope.check_host(name, record=True, url_hint=f"dns://{name}").allowed:
            allowed_candidates.append(name)
        else:
            blocked += 1
    if blocked:
        ctx.log("warning", f"范围校验拒绝了 {blocked} 个字典候选，未发起 DNS 查询")

    def resolve_one(name: str):
        return name, ctx.dns.resolve_subdomain(name)

    workers = max(1, min(DEFAULT_MAX_WORKERS, int(ctx.cfg.max_concurrency)))
    total = len(allowed_candidates)
    done = 0
    hits = 0
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dns-enum")
    futures = {}
    cancelled = False
    try:
        for name in allowed_candidates:
            if ctx.cancel_event.is_set():
                cancelled = True
                break
            if name in completed:
                done += 1
                continue
            futures[executor.submit(resolve_one, name)] = name
        for future in as_completed(futures):
            name = futures[future]
            try:
                _name, result = future.result()
            except StageCancelled:
                cancelled = True
                break
            except Exception as exc:  # 单个候选失败不应中断整体
                ctx.log("warning", f"子域枚举 {name} 失败: {type(exc).__name__}: {exc}")
                continue
            done += 1
            if result.error and not result.hit:
                ctx.log("warning", f"子域枚举 {name} 查询错误: {result.error}")
            elif result.hit:
                hits += 1
                details = []
                if result.a:
                    details.append("A=" + ",".join(result.a))
                if result.aaaa:
                    details.append("AAAA=" + ",".join(result.aaaa))
                if result.cname:
                    details.append("CNAME=" + ",".join(result.cname))
                value_text = "; ".join(details)
                confidence = "low" if wildcard_hit else "high"
                detail = f"字典枚举命中：{value_text}；来源=字典"
                if wildcard_hit:
                    detail += "；目标存在泛解析，命中可能为泛解析噪声"
                tags = ["dictionary", "source=字典", "kind=dns_enum", f"value={value_text}"]
                for cname in result.cname:
                    c = cname.lower().rstrip(".")
                    tags.append(f"cname={c}")
                    cname_map.setdefault(name, [])
                    if c not in cname_map[name]:
                        cname_map[name].append(c)
                _hf = Finding.create(
                        target_id=ctx.target.id,
                        category="domain",
                        title=name,
                        detail=detail,
                        source_module="subdomain_brute",
                        source_stage="dns_enum",
                        confidence=confidence,
                        evidence=f"{name}: {value_text}",
                        reproduce_cmd=f"dig {name} A +short; dig {name} AAAA +short; dig {name} CNAME +short",
                        tags=tags,
                        severity="info",
                    )
                findings.append(_hf)
                ctx.add(_hf)
            # 只有查询正常返回（含 NXDOMAIN）才标记完成，错误留待恢复重试。
            if not result.error:
                ctx.mark_completed(name)
            if done % 10 == 0 or done == total:
                ctx.progress(f"子域枚举: {done}/{total}（命中 {hits}）", done, total)
            if ctx.cancel_event.is_set():
                cancelled = True
                break
    finally:
        if cancelled or ctx.cancel_event.is_set():
            for f in futures:
                f.cancel()
        executor.shutdown(wait=True, cancel_futures=True)

    ctx.progress(f"子域枚举: {done}/{total}（命中 {hits}）", done, total)
    if cancelled or ctx.cancel_event.is_set():
        raise StageCancelled("用户已中止子域枚举")
    ctx.log("info", f"字典枚举完成：候选 {total}，命中 {hits}，泛解析={'是' if wildcard_hit else '否'}")
    return findings
