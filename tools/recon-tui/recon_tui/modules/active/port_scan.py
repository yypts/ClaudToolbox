"""端口发现（内置精简端口集）：TCP connect 探测，不发送任何应用层数据。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from ...core.context import ReconContext
from ...core.errors import BudgetExceeded, ScopeViolation, StageCancelled
from ...core.model import Finding

PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    1433,
    1521,
    2049,
    3000,
    3306,
    3389,
    5432,
    6379,
    8000,
    8080,
    8443,
    9000,
    9200,
    27017,
]


def run(ctx: ReconContext) -> list[Finding]:
    host = (ctx.target.primary_domain or "").strip().lower().rstrip(".")
    if not host:
        return []
    candidates: list[int] = []
    for port in PORTS:
        key = f"port:{host}:{port}"
        if key in ctx.completed():
            continue
        candidates.append(port)
    if not candidates:
        return []
    ctx.log("info", f"端口发现：{host}，候选 {len(candidates)} 个端口（TCP connect）")
    workers = max(1, min(int(ctx.cfg.max_concurrency), 20))

    def probe(port: int):
        if ctx.cancel_event.is_set():
            raise StageCancelled("用户已中止")
        return port, ctx.http.probe_tcp(host, port)

    findings: list[Finding] = []
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="port-scan")
    futures = {}
    cancelled = False
    budget_exc: BudgetExceeded | None = None
    try:
        for port in candidates:
            if ctx.cancel_event.is_set():
                cancelled = True
                break
            futures[executor.submit(probe, port)] = port
        for future in as_completed(futures):
            port = futures[future]
            try:
                _port, (ok, error) = future.result()
            except StageCancelled:
                cancelled = True
                break
            except BudgetExceeded as exc:
                budget_exc = exc
                cancelled = True
                break
            except ScopeViolation as exc:
                ctx.log("warning", f"范围校验拒绝端口探测 {host}:{port}: {exc.reason}")
                continue
            except Exception as exc:
                ctx.log("warning", f"端口探测 {host}:{port} 失败: {type(exc).__name__}: {exc}")
                continue
            ctx.mark_completed(f"port:{host}:{port}")
            if ok:
                _pf = Finding.create(
                        target_id=ctx.target.id,
                        category="port",
                        title=f"{host}:{port}",
                        detail=f"TCP 端口开放: {host}:{port}；仅连接性探测，未发送应用层数据。",
                        source_module="builtin_port_scan",
                        source_stage="port_scan",
                        confidence="high",
                        evidence=f"tcp connect {host}:{port} -> open",
                        reproduce_cmd=f"nc -vz -w {ctx.cfg.request_timeout} {host} {port}",
                        tags=["port", "tcp", "builtin", f"port={port}"],
                        severity="info",
                    )
                findings.append(_pf)
                ctx.add(_pf)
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
        raise StageCancelled("用户已中止端口发现")
    ctx.log("info", f"端口发现完成：开放 {len(findings)} 个")
    return findings
