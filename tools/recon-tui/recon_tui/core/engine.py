"""侦察编排引擎：阶段顺序执行、共享产物、预算、恢复与外部适配器调度。"""
from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from .config import AppConfig
from .context import RawItem, ReconContext
from .dns_client import DnsClient
from .errors import (
    AuthorizationError,
    BudgetExceeded,
    BudgetPreflightError,
    ScopeViolation,
    StageCancelled,
    ToolExecutionError,
    ToolUnavailable,
)
from .http_client import HttpClient
from .model import (
    ACTIVE_STAGES,
    STAGE_LABELS,
    STAGES,
    BlockedRequest,
    Finding,
    RateConfig,
    Target,
    sanitize_text,
    utc_now,
)
from .ratelimit import RateLimiter, RequestBudget
from .safety import assert_stage_allowed, require_authorized
from .scope import ScopeChecker
from .storage import SessionStore


def _module_run_modules():
    """延迟导入，避免引擎与 UI/适配器循环。"""
    from ..modules.active import http_probe, manifest, port_scan, robots, sitemap, tls_cert
    from ..modules.directory import builtin_dir_enum
    from ..modules.dns import records, subdomain_brute, takeover_hints
    from ..modules.fingerprint import tech, waf
    from ..modules.js import collector, endpoint_extractor, secret_patterns, sourcemap_check
    from ..modules.notes import (
        aggregator,
        data_attr_extractor,
        error_leak_extractor,
        header_note_extractor,
        hidden_field_extractor,
        html_comment_extractor,
        inline_config_extractor,
        js_comment_extractor,
        meta_extractor,
        sensitive_file_probe,
        sensitive_pattern_matcher,
    )
    from ..modules.passive import crtsh, ptr_lookup, wayback, whois_lookup

    return {
        "passive": [crtsh, wayback, whois_lookup, ptr_lookup],
        "dns_enum": [records, subdomain_brute, takeover_hints],
        "active": [http_probe, tls_cert, robots, sitemap, manifest],
        "fingerprint": [tech, waf],
        "js_analysis": [collector, endpoint_extractor, secret_patterns, sourcemap_check],
        "notes": [
            html_comment_extractor,
            js_comment_extractor,
            meta_extractor,
            hidden_field_extractor,
            data_attr_extractor,
            inline_config_extractor,
            header_note_extractor,
            error_leak_extractor,
            sensitive_pattern_matcher,
        ],
        "port_scan": [port_scan],
        "_notes_aggregator": aggregator,
        "_sensitive_file_probe": sensitive_file_probe,
        "_builtin_dir_enum": builtin_dir_enum,
    }


class ReconEngine:
    def __init__(self, app_cfg: AppConfig | None = None, session_store: SessionStore | None = None):
        from .config import load_config

        self.app_cfg = app_cfg or load_config()
        self.cfg = self.app_cfg.rate.validate()
        self.store = session_store or SessionStore(self.app_cfg.session_dir)
        from ..adapters.registry import AdapterRegistry

        self.adapters = AdapterRegistry(self.app_cfg)
        self.target: Target | None = None
        self.findings: list[Finding] = []
        self.raw_outputs: list[dict[str, Any]] = []
        self.logs: list[dict[str, Any]] = []
        self.stage_states: dict[str, dict[str, Any]] = {
            s: {"status": "idle", "completed": set()} for s in STAGES
        }
        self.artifact_data: dict[str, Any] = {}
        self.options: dict[str, Any] = {
            "directory_tool": "dirsearch",
            "sensitive_file_probe": False,
            "enhance_mode": False,
            "enabled_adapters": set(),
        }
        self.current_stage: str = ""
        self.last_progress: str = ""
        self._response_events: dict[str, threading.Event] = {}
        self._lock = threading.RLock()
        # 默认运行时（无目标时便于 UI 展示统计）。
        self.target = None
        self._build_runtime()

    # -------------------------------------------------------------- runtime
    def _build_runtime(self) -> None:
        if self.target is not None:
            in_scope = list(self.target.in_scope)
            out_scope = list(self.target.out_of_scope)
        else:
            in_scope, out_scope = [], []
        self.scope = ScopeChecker(in_scope, out_scope, on_blocked=None, dedupe_blocked=True)
        limit = int(self.cfg.max_total_requests)
        self.budget = RequestBudget(limit)
        self.limiter = RateLimiter(self.cfg, self.budget)
        self.cancel_event = self.limiter.cancel_event()
        self.http = HttpClient(
            self.scope,
            self.limiter,
            cfg=self.cfg,
            authorized=bool(self.target and self.target.authorized),
            require_authorized=True,
            cancel_event=self.cancel_event,
        )
        self.public_http = HttpClient(
            self.scope,
            self.limiter,
            cfg=self.cfg,
            authorized=True,
            require_authorized=False,
            allow_public=True,
            cancel_event=self.cancel_event,
        )
        ns = self.app_cfg.dns_nameservers
        port = self.app_cfg.dns_port
        self.dns = DnsClient(
            self.limiter,
            self.cfg,
            scope=self.scope,
            allow_public=False,
            nameservers=ns or None,
            port=port,
            cancel_event=self.cancel_event,
        )
        self.public_dns = DnsClient(
            self.limiter,
            self.cfg,
            scope=None,
            allow_public=True,
            nameservers=ns or None,
            port=port,
            cancel_event=self.cancel_event,
        )

    def set_target(self, target: Target | None) -> None:
        """设置新目标并清空当前运行状态（新会话）。"""
        self.target = target
        self.findings = []
        self.raw_outputs = []
        self.logs = []
        self.stage_states = {s: {"status": "idle", "completed": set()} for s in STAGES}
        self.artifact_data = {}
        self.current_stage = ""
        self._build_runtime()
        if target is not None:
            self.log("info", f"新目标已载入: {target.name or target.primary_domain}（authorized={target.authorized}）")

    def update_target(self, target: Target) -> None:
        """更新当前目标的范围/授权而不清空会话。"""
        if self.target is None or target.id != self.target.id:
            self.set_target(target)
            return
        self.target = target
        self.scope.update_rules(target.in_scope, target.out_of_scope)
        self.http.authorized = bool(target.authorized and (target.authorization_note or "").strip())
        self.http.require_authorized = True
        # 授权状态变化也同步 public 客户端（其不受目标授权门禁，但保持 cfg 一致）。
        self.public_http.cfg = self.cfg
        self.dns.cfg = self.cfg
        self.public_dns.cfg = self.cfg
        self.persist()

    def set_rate_config(self, rate: RateConfig) -> None:
        rate = rate.validate()
        self.cfg = rate
        self.app_cfg.rate = rate
        self.limiter.update_config(rate)
        self.budget.set_limit(rate.max_total_requests)
        self.http.cfg = rate
        self.public_http.cfg = rate
        self.dns.cfg = rate
        self.public_dns.cfg = rate

    def increase_budget(self, additional: int) -> int:
        new_limit = self.budget.increase(additional)
        self.cfg.max_total_requests = new_limit
        self.app_cfg.rate.max_total_requests = new_limit
        return new_limit

    # ------------------------------------------------------------- logging/raw
    def log(self, level: str, message: str) -> None:
        item = {"ts": utc_now(), "level": level, "message": sanitize_text(message, 3000)}
        with self._lock:
            self.logs.append(item)
            if len(self.logs) > 1200:
                self.logs = self.logs[-1000:]

    def _append_raw(self, item: RawItem) -> None:
        data = {
            "stage": item.stage,
            "label": item.label,
            "text": item.text,
            "timestamp": item.timestamp,
        }
        with self._lock:
            self.raw_outputs.append(data)
            if len(self.raw_outputs) > 250:
                self.raw_outputs = self.raw_outputs[-200:]

    def progress(self, message: str, current: int | None = None, total: int | None = None) -> None:
        # 引擎本身仅保存当前进度；UI 通过回调接收。
        self.last_progress = message

    # ------------------------------------------------------------- session IO
    def _serializable_stage_state(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for stage, state in self.stage_states.items():
            completed = state.get("completed", set())
            out[stage] = {
                "status": state.get("status", "idle"),
                "completed": sorted(str(x) for x in completed) if isinstance(completed, (set, list, tuple)) else [],
            }
        return out

    def persist(self) -> None:
        if self.target is None:
            return
        try:
            self.store.save(
                target=self.target,
                findings=self.findings,
                stage_state=self._serializable_stage_state(),
                blocked_requests=list(self.scope.blocked),
                budget_used=self.budget.used,
                raw_outputs=self.raw_outputs,
                logs=self.logs,
            )
        except Exception as exc:
            self.log("error", f"会话保存失败: {type(exc).__name__}: {exc}")

    def load_session(self, data: dict[str, Any]) -> bool:
        raw_target = data.get("target")
        if not isinstance(raw_target, dict):
            return False
        try:
            target = Target.from_dict(raw_target)
        except Exception:
            return False
        self.target = target
        self.findings = []
        for raw in data.get("findings", []) or []:
            try:
                self.findings.append(Finding.from_dict(raw))
            except Exception:
                continue
        self.stage_states = {s: {"status": "idle", "completed": set()} for s in STAGES}
        for stage, state in (data.get("stage_state") or {}).items():
            if stage not in self.stage_states or not isinstance(state, dict):
                continue
            status = str(state.get("status") or "idle")
            if status in {"running", "budget"}:
                status = "paused"
            completed = state.get("completed") or []
            self.stage_states[stage] = {"status": status, "completed": set(str(x) for x in completed)}
        self.raw_outputs = [r for r in (data.get("raw_outputs") or []) if isinstance(r, dict)]
        self.logs = [l for l in (data.get("logs") or []) if isinstance(l, dict)]
        self.artifact_data = {}
        self.current_stage = ""
        # 页面 HTML/JS 内容不落盘（避免保存敏感值）。如果依赖这些内存产物的后续阶段尚未完成，
        # 清除主动探测/JS 收集的完成标记，允许用户重跑它们以重新填充内存产物。
        dependent_pending = any(
            self.stage_states.get(s, {}).get("status") != "done"
            for s in ("fingerprint", "js_analysis", "notes")
        )
        if dependent_pending:
            for s in ("active", "js_analysis"):
                st = self.stage_states.get(s)
                if st and (st.get("status") == "done" or st.get("completed")):
                    st["completed"] = set()
                    st["status"] = "idle"
        self._build_runtime()
        used = int(data.get("budget_used") or 0)
        self.budget.restore_used(used)
        self.scope.blocked = []
        self.scope._blocked_keys = set()
        for raw in data.get("blocked_requests", []) or []:
            if not isinstance(raw, dict):
                continue
            item = BlockedRequest(
                url=str(raw.get("url") or ""),
                reason=str(raw.get("reason") or ""),
                timestamp=str(raw.get("timestamp") or utc_now()),
                stage=str(raw.get("stage") or ""),
            )
            self.scope.blocked.append(item)
            self.scope._blocked_keys.add((item.url, item.reason))
        self.log("info", f"已恢复会话: {target.name or target.primary_domain}（发现 {len(self.findings)} 条）")
        if dependent_pending:
            self.log("warning", "页面 HTML/JS 内容不落盘：已重置主动探测/JS 收集的完成标记，重跑后可继续页面备注/指纹阶段")
        return True

    def load_latest(self) -> bool:
        data = self.store.load_latest()
        return self.load_session(data) if data else False

    def delete_stage_progress(self, stage: str) -> None:
        """清除某阶段的完成标记；用于“重新执行”而不清空历史 Finding。"""
        if stage in self.stage_states:
            self.stage_states[stage]["completed"].clear()
            self.stage_states[stage]["status"] = "idle"

    # ------------------------------------------------------------ confirmation
    def estimate_requests(self, stage: str) -> dict[str, Any]:
        """阶段确认框的预计请求数（仅估计，实际由 RateLimiter/预算硬约束）。"""
        cfg = self.cfg
        if stage == "dns_enum":
            wl = self.app_cfg.wordlist_path("subdomains_top5000.txt", override=self.app_cfg.subdomain_wordlist)
            try:
                count = sum(
                    1 for line in wl.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")
                )
            except OSError:
                count = 0
            return {"requests": count + 12, "detail": f"DNS 记录 8 次 + 字典 {count} 个候选 + 泛解析/AAAA 余量"}
        if stage == "active":
            urls = len(self.target.urls) if self.target else 0
            domain = (self.target.primary_domain if self.target else "") or ""
            base_count = max(urls, 2 if domain else 0) + 2
            return {"requests": base_count * 2 + 12, "detail": f"约 {base_count} 个基础 URL × HEAD/GET + robots/sitemap/manifest/TLS"}
        if stage == "fingerprint":
            return {"requests": 0, "detail": "仅分析已有响应/页面，不新增请求"}
        if stage == "directory":
            tool = self.options.get("directory_tool", "dirsearch")
            if tool == "builtin":
                wl = self.app_cfg.wordlist_path("dirsearch_wordlist.txt", override=self.app_cfg.wordlist)
                try:
                    lines = sum(1 for line in wl.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
                except OSError:
                    lines = 0
                extra = 0
                if self.app_cfg.extra_wordlist:
                    try:
                        extra = sum(
                            1 for line in Path(self.app_cfg.extra_wordlist).expanduser().read_text(encoding="utf-8", errors="replace").splitlines()
                            if line.strip() and not line.lstrip().startswith("#")
                        )
                    except OSError:
                        extra = 0
                return {"requests": lines + extra + 20, "detail": f"内置降级字典约 {lines} 条 + 用户字典 {extra} 条（含 robots/JS 线索）"}
            wl = self.app_cfg.wordlist_path("dirsearch_wordlist.txt", override=self.app_cfg.wordlist)
            try:
                lines = sum(
                    1 for line in wl.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")
                )
            except OSError:
                lines = 0
            return {"requests": lines, "detail": f"{tool} 按内置字典 {lines} 行预扣预算；--max-rate={min(cfg.per_host_rps, cfg.max_rps)}"}
        if stage == "js_analysis":
            scripts = 0
            if self.target is not None:
                for page in self.artifact_data.get("pages", []):
                    scripts += (page.get("html") or "").count("<script")
            return {"requests": min(50, max(1, scripts)) if scripts else 1, "detail": "最多 50 个同源 JS（单文件 ≤2MB），外加可选 katana"}
        if stage == "notes":
            if self.options.get("sensitive_file_probe"):
                from ..core.config import load_config
                files = (self.app_cfg.load_yaml_rule("sensitive_files.yaml", {}) or {}).get("files", [])
                return {"requests": len(files), "detail": f"备注提取默认 0 请求；敏感文件探测另行确认 {len(files)} 个路径"}
            return {"requests": 0, "detail": "只消费已下载内容，不新增请求（敏感文件探测需另行确认）"}
        if stage == "port_scan":
            from ..modules.active.port_scan import PORTS
            return {"requests": len(PORTS), "detail": f"内置 TCP 端口列表 {len(PORTS)} 个"}
        if stage == "passive":
            return {"requests": 8, "detail": "crt.sh、Wayback、WHOIS（最多 2 次连接）与公共 PTR"}
        return {"requests": 0, "detail": ""}

    # ------------------------------------------------------------- stage run
    def _make_context(
        self,
        stage: str,
        progress_cb: Callable[[str, int | None, int | None], None] | None,
        tool_confirm: Callable[[list[str], Any, str], bool] | None,
        sensitive_confirm: Callable[[list[dict[str, Any]]], bool] | None,
    ) -> ReconContext:
        state = self.stage_states.setdefault(stage, {"status": "idle", "completed": set()})
        if not isinstance(state.get("completed"), set):
            state["completed"] = set(state.get("completed") or [])
        return ReconContext(
            stage=stage,
            target=self.target,  # type: ignore[arg-type]
            cfg=self.cfg,
            app_cfg=self.app_cfg,
            scope=self.scope,
            limiter=self.limiter,
            budget=self.budget,
            http=self.http,
            public_http=self.public_http,
            dns=self.dns,
            public_dns=self.public_dns,
            cancel_event=self.cancel_event,
            prior_findings=list(self.findings),
            stage_state=state,
            data=self.artifact_data,
            options=self.options,
            adapters=self.adapters,
            confirm_tool=tool_confirm,
            confirm_sensitive=sensitive_confirm,
            progress_cb=progress_cb,
            log_cb=self.log,
            raw_cb=self._append_raw,
        )

    def _add_ctx_findings(self, ctx: ReconContext) -> None:
        with self._lock:
            for f in ctx.findings:
                if isinstance(f, Finding) and f not in self.findings:
                    self.findings.append(f)

    def _ingest(self, ctx: ReconContext) -> None:
        stage = ctx.stage
        ctx.findings = [f for f in ctx.findings if isinstance(f, Finding)]
        if stage == "notes":
            has_artifacts = bool(self.artifact_data.get("pages") or self.artifact_data.get("js_files"))
            if has_artifacts:
                # notes 提取每次基于全量已下载内容重新生成，替换旧的备注 Finding，避免重复累计。
                self.findings = [
                    f for f in self.findings
                    if not (f.source_stage == "notes" and f.source_module != "sensitive_file_probe")
                ]
                existing_sensitive = {
                    (f.category, f.title, f.detail) for f in self.findings if f.source_module == "sensitive_file_probe"
                }
                for f in ctx.findings:
                    if f.source_module == "sensitive_file_probe" and (f.category, f.title, f.detail) in existing_sensitive:
                        continue
                    if f not in self.findings:
                        self.findings.append(f)
            else:
                # 重启后未恢复页面产物：保留历史备注；只合入可独立生成的敏感文件 Finding。
                for f in ctx.findings:
                    if f.source_module == "sensitive_file_probe" and f not in self.findings:
                        self.findings.append(f)
            return

        existing_keys = {
            (f.category, f.title, f.source_module, f.detail) for f in self.findings
        }
        for f in ctx.findings:
            key = (f.category, f.title, f.source_module, f.detail)
            if key in existing_keys:
                continue
            existing_keys.add(key)
            self.findings.append(f)

    def _run_module(self, ctx: ReconContext, module: Any) -> None:
        name = getattr(module, "__name__", str(module)).rsplit(".", 1)[-1]
        ctx.progress(f"{STAGE_LABELS.get(ctx.stage, ctx.stage)}：{name}")
        added_before = {id(f) for f in ctx.findings}
        try:
            result = module.run(ctx) or []
        except BaseException:
            raise
        for f in result:
            if isinstance(f, Finding) and id(f) not in added_before and f not in ctx.findings:
                ctx.findings.append(f)

    def _dispatch_builtin(
        self,
        ctx: ReconContext,
        stage: str,
        tool_confirm: Callable[[list[str], Any, str], bool] | None,
        sensitive_confirm: Callable[[list[dict[str, Any]]], bool] | None,
    ) -> None:
        mods = _module_run_modules()
        if stage == "directory":
            self._run_directory(ctx, mods)
            return
        if stage == "notes":
            for module in mods["notes"]:
                if ctx.cancel_event.is_set():
                    raise StageCancelled("用户已中止")
                self._run_module(ctx, module)
            # 先汇总去重，再做可选的敏感文件探测（仅存在性）。
            mods["_notes_aggregator"].run(ctx)
            if self.options.get("sensitive_file_probe"):
                require_authorized(self.target, "敏感文件探测")
                probe = mods["_sensitive_file_probe"]
                result = probe.run(ctx) or []
                for f in result:
                    if f not in ctx.findings:
                        ctx.findings.append(f)
            return
        for module in mods.get(stage, []):
            if ctx.cancel_event.is_set():
                raise StageCancelled("用户已中止")
            self._run_module(ctx, module)
        # 可选外部增强适配器（directory 单独处理）。
        if self.options.get("enhance_mode"):
            self._run_enhancements(ctx, stage, tool_confirm)

    # ------------------------------------------------------------- directory
    def _directory_base_url(self, ctx: ReconContext) -> str:
        for raw in self.target.urls:  # type: ignore[union-attr]
            u = (raw or "").strip()
            if not u:
                continue
            if not u.startswith(("http://", "https://")):
                u = "https://" + u
            return u.rstrip("/")
        for page in ctx.data.get("pages", []):
            final = str(page.get("final_url") or page.get("url") or "")
            if final.startswith(("http://", "https://")):
                from urllib.parse import urlsplit

                sp = urlsplit(final)
                return f"{sp.scheme}://{sp.netloc}"
        domain = (self.target.primary_domain if self.target else "") or ""
        return f"https://{domain}" if domain else ""

    def _read_output_file(self, path: Path) -> str | None:
        try:
            if path.is_file():
                return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        return None

    def _cleanup(self, path: Path) -> None:
        try:
            if path.is_file():
                path.unlink()
        except OSError:
            pass

    def _run_adapter_common(
        self,
        ctx: ReconContext,
        adapter: Any,
        *,
        base_url: str,
        wordlist: Path | None,
        confirm_cb: Callable[[list[str], Any, str], bool] | None,
        budget_strict: bool,
        allow_parse_failure: bool,
        reserve_first: bool = True,
    ) -> None:
        tool_dir = self.app_cfg.session_dir / (self.target.id if self.target else "session") / "tmp"
        try:
            tool_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            ctx.log("error", f"无法创建外部工具临时目录: {exc}")
            return
        out_path = tool_dir / f"{adapter.id}-{uuid.uuid4().hex[:12]}{adapter.output_suffix}"
        from ..adapters.base import AdapterRequest

        req = AdapterRequest(
            target=self.target,  # type: ignore[arg-type]
            cfg=self.cfg,
            base_url=base_url,
            output_path=out_path,
            wordlist=wordlist,
        )
        try:
            command = adapter.build_cmd(req)
        except Exception as exc:
            ctx.log("error", f"{adapter.name} 命令构造失败: {type(exc).__name__}: {exc}")
            return
        estimate = command.estimated_requests
        reservation = None
        if reserve_first:
            try:
                reservation = self.budget.reserve(estimate)
            except BudgetExceeded as exc:
                if budget_strict:
                    raise BudgetPreflightError(exc.limit, exc.used, estimate) from exc
                ctx.log("warning", f"{adapter.name} 预算不足，跳过：需要 {estimate}，剩余 {self.budget.remaining}")
                return
        # 命令必须由用户确认；拒绝则取消预扣。
        try:
            approved = ctx.confirm_tool(command.cmd, adapter, adapter.description)
        except Exception as exc:
            ctx.log("error", f"{adapter.name} 确认流程异常: {exc}")
            approved = False
        if not approved:
            if reservation:
                reservation.cancel()
            ctx.log("info", f"用户未确认 {adapter.name} 命令，已跳过")
            return
        ctx.progress(f"执行 {adapter.name}: {base_url}")
        try:
            proc = adapter.run_process(command, self.cancel_event)
        except Exception as exc:
            if reservation:
                reservation.cancel()
            self._cleanup(out_path)
            ctx.log("error", f"{adapter.name} 执行异常: {type(exc).__name__}: {exc}")
            return
        output_text = self._read_output_file(out_path)
        ctx.raw(f"{adapter.name} stdout", proc.stdout or "", max_len=65536)
        ctx.raw(f"{adapter.name} stderr", proc.stderr or "", max_len=32768)
        if output_text is not None:
            ctx.raw(f"{adapter.name} 输出文件", output_text, max_len=65536)
        actual = None
        try:
            actual = adapter.request_count(proc.stdout or "", output_text)
        except Exception:
            actual = None
        if actual is None:
            # ffuf/其他工具无法可靠得到请求数：有输出文件时保守按估算结算，否则按 0。
            actual = estimate if (proc.returncode == 0 and output_text is not None) else 0
        if reservation:
            reservation.settle(max(0, int(actual or 0)))
            if actual and actual > estimate:
                ctx.log("warning", f"{adapter.name} 实际请求数 {actual} 超过预扣 {estimate}，已按实际结算")
        self.limiter.record_external(max(0, int(actual or 0)))
        if proc.cancelled or self.cancel_event.is_set():
            self._cleanup(out_path)
            raise StageCancelled(f"用户已中止 {adapter.name}")
        if proc.error:
            self._cleanup(out_path)
            ctx.log("error", f"{adapter.name} 启动失败: {proc.error}")
            return
        if proc.timed_out:
            ctx.log("error", f"{adapter.name} 执行超时（{command.timeout_seconds:.0f}s），已终止")
        if proc.returncode not in (0, None) and not (output_text or proc.stdout):
            ctx.log("error", f"{adapter.name} 退出码 {proc.returncode}，无输出可解析: {sanitize_text(proc.stderr, 500)}")
            self._cleanup(out_path)
            return
        if proc.returncode not in (0, None):
            ctx.log("warning", f"{adapter.name} 退出码 {proc.returncode}，尝试解析已有输出")
        try:
            findings = adapter.parse(
                proc.stdout or "",
                proc.stderr or "",
                output_text=output_text,
                target=self.target,
                scope=self.scope,
            )
        except Exception as exc:
            # 解析失败保留原始输出，不阻塞其他适配器。
            ctx.log("warning", f"{adapter.name} 输出解析失败（原始输出已保留）: {type(exc).__name__}: {exc}")
            self._cleanup(out_path)
            return
        for f in findings:
            if f not in ctx.findings:
                ctx.findings.append(f)
        ctx.log("info", f"{adapter.name} 完成：解析 {len(findings)} 条 Finding")
        self._cleanup(out_path)

    def _run_directory(self, ctx: ReconContext, mods: dict[str, Any]) -> None:
        tool = str(self.options.get("directory_tool") or "dirsearch")
        if tool == "builtin":
            self._run_module(ctx, mods["_builtin_dir_enum"])
            return
        adapter_id = "ffuf" if tool == "ffuf" else "dirsearch"
        adapter = self.adapters.get(adapter_id)
        if adapter is None:
            raise ToolUnavailable(adapter_id, f"{adapter_id} 适配器未注册")
        if not adapter.available():
            if adapter_id == "dirsearch":
                raise ToolUnavailable(
                    "dirsearch",
                    "dirsearch 不可用，请检查安装或使用 --fallback-dir 切换到内置字典模式",
                    adapter.install_hint,
                )
            raise ToolUnavailable(adapter_id, f"{adapter.name} 不可用。{adapter.install_hint}", adapter.install_hint)
        base_url = self._directory_base_url(ctx)
        # 范围校验在构造/执行外部命令之前进行：-u 目标 URL 不在范围则拒绝，不执行。
        if not base_url:
            ctx.log("warning", "目录发现：没有可用的基础 URL")
            return
        decision = self.scope.check(base_url, record=True)
        if not decision.allowed:
            raise ScopeViolation(base_url, decision.reason)
        wordlist = self.app_cfg.wordlist_path("dirsearch_wordlist.txt", override=self.app_cfg.wordlist)
        if not wordlist.is_file():
            ctx.log("error", f"目录发现字典不存在: {wordlist}")
            return
        self._run_adapter_common(
            ctx,
            adapter,
            base_url=base_url,
            wordlist=wordlist,
            confirm_cb=None,  # 使用 ctx 中保存的确认回调
            budget_strict=True,
            allow_parse_failure=True,
        )

    def _run_enhancements(
        self,
        ctx: ReconContext,
        stage: str,
        tool_confirm: Callable[[list[str], Any, str], bool] | None,
    ) -> None:
        enabled = set(self.options.get("enabled_adapters") or [])
        for adapter in self.adapters.enhancement_adapters(stage):
            if adapter.id not in enabled:
                continue
            if not adapter.available():
                ctx.log("warning", f"增强适配器 {adapter.name} 不可用，已跳过：{adapter.install_hint}")
                continue
            base_url = self._directory_base_url(ctx) if adapter.id in {"httpx", "katana"} else ""
            if adapter.id in {"httpx", "katana"} and not base_url:
                base_url = f"https://{(self.target.primary_domain if self.target else '')}"
            if adapter.id == "httpx":
                base_url = self._directory_base_url(ctx) or base_url
            # 外部增强只调用已显式启用且已确认的命令；不做静默降级。
            estimate = 1
            reservation = None
            if adapter.id == "naabu":
                estimate = 100
            try:
                reservation = self.budget.reserve(estimate)
            except BudgetExceeded:
                ctx.log("warning", f"增强适配器 {adapter.name} 预算不足，已跳过")
                continue
            out_path = self.app_cfg.session_dir / (self.target.id if self.target else "session") / "tmp" / (
                f"{adapter.id}-{uuid.uuid4().hex[:12]}{adapter.output_suffix}"
            )
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                from ..adapters.base import AdapterRequest

                req = AdapterRequest(
                    target=self.target,  # type: ignore[arg-type]
                    cfg=self.cfg,
                    base_url=base_url,
                    output_path=out_path,
                )
                command = adapter.build_cmd(req)
                if not ctx.confirm_tool(command.cmd, adapter, adapter.description):
                    reservation.cancel()
                    ctx.log("info", f"用户未确认增强适配器 {adapter.name}，已跳过")
                    continue
                proc = adapter.run_process(command, self.cancel_event)
                output_text = self._read_output_file(out_path)
                ctx.raw(f"{adapter.name} stdout", proc.stdout or "", max_len=65536)
                ctx.raw(f"{adapter.name} stderr", proc.stderr or "", max_len=32768)
                if output_text is not None:
                    ctx.raw(f"{adapter.name} 输出文件", output_text, max_len=65536)
                actual = adapter.request_count(proc.stdout or "", output_text)
                reservation.settle(max(0, int(actual if actual is not None else estimate)))
                self.limiter.record_external(actual or estimate)
                if proc.cancelled or self.cancel_event.is_set():
                    raise StageCancelled(f"用户已中止 {adapter.name}")
                if proc.error:
                    ctx.log("error", f"{adapter.name} 启动失败: {proc.error}")
                    continue
                if proc.timed_out:
                    ctx.log("error", f"{adapter.name} 执行超时，已终止")
                try:
                    findings = adapter.parse(
                        proc.stdout or "",
                        proc.stderr or "",
                        output_text=output_text,
                        target=self.target,
                        scope=self.scope,
                    )
                except Exception as exc:
                    ctx.log("warning", f"{adapter.name} 输出解析失败（原始输出已保留）: {type(exc).__name__}: {exc}")
                    continue
                for f in findings:
                    if f not in ctx.findings:
                        ctx.findings.append(f)
                ctx.log("info", f"增强适配器 {adapter.name} 完成：{len(findings)} 条 Finding")
            except StageCancelled:
                if reservation:
                    reservation.cancel()
                raise
            except Exception as exc:
                if reservation:
                    reservation.cancel()
                ctx.log("error", f"增强适配器 {adapter.name} 执行失败: {type(exc).__name__}: {exc}")
            finally:
                self._cleanup(out_path)

    # ------------------------------------------------------------------ public
    def run_stage(
        self,
        stage: str,
        *,
        progress_cb: Callable[[str, int | None, int | None], None] | None = None,
        tool_confirm: Callable[[list[str], Any, str], bool] | None = None,
        sensitive_confirm: Callable[[list[dict[str, Any]]], bool] | None = None,
    ) -> list[Finding]:
        if self.target is None:
            raise AuthorizationError("未选择目标")
        if stage not in STAGES:
            raise ValueError(f"未知阶段: {stage}")
        if stage in ACTIVE_STAGES:
            assert_stage_allowed(self.target, stage)
        if stage == "notes" and self.options.get("sensitive_file_probe"):
            require_authorized(self.target, "敏感文件探测")
        self.cancel_event.clear()
        self.limiter.clear_cancel()
        self.current_stage = stage
        state = self.stage_states.setdefault(stage, {"status": "idle", "completed": set()})
        if not isinstance(state.get("completed"), set):
            state["completed"] = set(state.get("completed") or [])
        state["status"] = "running"
        ctx = self._make_context(stage, progress_cb, tool_confirm, sensitive_confirm)
        error: BaseException | None = None
        try:
            self._dispatch_builtin(ctx, stage, tool_confirm, sensitive_confirm)
            state["status"] = "done"
            self.log("info", f"阶段完成: {STAGE_LABELS.get(stage, stage)}")
        except StageCancelled as exc:
            state["status"] = "cancelled"
            error = exc
            ctx.log("warning", f"阶段已中止: {STAGE_LABELS.get(stage, stage)}（已完成发现保留）")
        except BudgetExceeded as exc:
            state["status"] = "budget"
            error = exc
            ctx.log("warning", f"已达请求预算上限: {exc}")
        except Exception as exc:
            state["status"] = "error"
            error = exc
            ctx.log("error", f"阶段 {STAGE_LABELS.get(stage, stage)} 失败: {type(exc).__name__}: {exc}")
        finally:
            # 无论完成、中止还是出错，已完成模块的部分发现都要保留。
            self._ingest(ctx)
            self.persist()
        result = list(ctx.findings)
        if error is not None:
            raise error
        return result

    def abort(self) -> None:
        self.cancel_event.set()
        self.limiter.request_cancel()

    def status_snapshot(self) -> dict[str, Any]:
        used, limit = self.budget.snapshot()
        return {
            "target": self.target.primary_domain if self.target else "",
            "stage": self.current_stage,
            "used": used,
            "limit": limit,
            "recent_rps": self.limiter.recent_rps(),
            "findings": len(self.findings),
            "blocked": len(self.scope.blocked),
        }
