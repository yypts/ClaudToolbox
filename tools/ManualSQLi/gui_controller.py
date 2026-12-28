"""UI-independent controller for the ManualSQLi desktop GUI."""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from config.settings import Settings, SettingsError, load_settings, save_settings
from core.history import HistoryEntry, HistoryStore, HistorySummary
from core.payload import PayloadTrace
from core.request import (
    HttpSender,
    PreparedRequest,
    RequestBuildError,
    RequestBuilder,
    RequestSendError,
    parse_json_path,
    parse_raw_request,
    split_url_query,
)
from core.response import (
    format_html,
    format_json,
    format_response_body,
    search_body,
    unified_body_diff,
)
from core.transform import run_pipeline
from models.request import (
    BodyType,
    HttpMethod,
    InjectionLocation,
    InjectionPoint,
    KeyValue,
    RequestTemplate,
)
from models.result import ResponseData
from transforms import build_builtin_registry
from transforms.base import RuleRegistry, TransformError, TransformStep
from config.settings import TransformConfig

HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def parse_header_line(line: str) -> tuple[str, str]:
    if ":" not in line:
        raise ValueError("请求头格式应为 Name: value")
    name, value = line.split(":", 1)
    name = name.strip()
    if not name or not HEADER_NAME_RE.match(name):
        raise ValueError(f"无效的请求头名称: {name!r}")
    return name, value.strip()


def set_header(headers: dict[str, str], name: str, value: str) -> None:
    existing = next((key for key in headers if key.lower() == name.lower()), None)
    if existing is not None and existing != name:
        del headers[existing]
    headers[name] = value


def parse_cookie_line(line: str) -> tuple[str, str]:
    if "=" not in line:
        raise ValueError("Cookie 格式应为 name=value")
    name, value = line.split("=", 1)
    name = name.strip()
    if not name:
        raise ValueError("Cookie 名称不能为空")
    return name, value


def parse_field_line(line: str) -> KeyValue:
    if "=" not in line:
        raise ValueError("字段格式应为 name=value")
    name, value = line.split("=", 1)
    name = name.strip()
    if not name:
        raise ValueError("字段名称不能为空")
    return KeyValue(name=name, value=value)


def parse_header_lines(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, value = parse_header_line(line)
        set_header(headers, name, value)
    return headers


def parse_cookie_lines(text: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        name, value = parse_cookie_line(line)
        cookies[name] = value
    return cookies


def parse_field_lines(text: str) -> list[KeyValue]:
    return [parse_field_line(line) for line in text.splitlines() if line.strip()]


class GuiController:
    """State, validation and history/response helpers for the GUI."""

    def __init__(
        self,
        settings: Settings | None = None,
        registry: RuleRegistry | None = None,
        history: HistoryStore | None = None,
        template: RequestTemplate | None = None,
        *,
        authorization_confirmed: bool = False,
        initial_trace: PayloadTrace | None = None,
        settings_path: Path | None = None,
    ) -> None:
        self.settings_path = settings_path
        self.settings = settings or load_settings(settings_path)
        self.registry = registry or build_builtin_registry()
        self.custom_report = self.registry.load_custom(self.settings.custom_rules_path())
        self.history = history or HistoryStore(self.settings)
        self.template = template
        self.authorization_confirmed = authorization_confirmed
        self.approved_hosts: set[str] = set()
        self.responses: list[tuple[int | None, ResponseData, PreparedRequest, HistoryEntry | None]] = []
        self.feedback = "就绪"
        self.warnings: list[str] = []
        self.last_trace: PayloadTrace | None = initial_trace
        self.last_prepared: PreparedRequest | None = None
        self.builder = RequestBuilder()
        self.sender = HttpSender(self.settings)
        if self.custom_report.errors:
            self.warnings.extend(str(err) for err in self.custom_report.errors)

    # ------------------------------------------------------------- templates
    def build_template(
        self,
        *,
        raw_mode: bool,
        method: str,
        url: str,
        inject: str,
        location: str,
        headers_text: str,
        cookies_text: str,
        body_type: str,
        form_text: str,
        json_text: str,
        multipart_text: str,
        raw_text: str,
        raw_marker: str,
        raw_scheme: str,
    ) -> RequestTemplate:
        template = self.template_from_form(
            raw_mode=raw_mode, method=method, url=url, inject=inject, location=location,
            headers_text=headers_text, cookies_text=cookies_text, body_type=body_type,
            form_text=form_text, json_text=json_text, multipart_text=multipart_text,
            raw_text=raw_text, raw_marker=raw_marker, raw_scheme=raw_scheme,
        )
        self.template = template
        self.feedback = "请求模板已更新"
        return template

    def template_from_form(
        self,
        *,
        raw_mode: bool,
        method: str,
        url: str,
        inject: str,
        location: str,
        headers_text: str,
        cookies_text: str,
        body_type: str,
        form_text: str,
        json_text: str,
        multipart_text: str,
        raw_text: str,
        raw_marker: str,
        raw_scheme: str,
    ) -> RequestTemplate:
        if raw_mode:
            if not raw_text.strip():
                raise ValueError("Raw 请求不能为空")
            marker = raw_marker.strip() or "{{INJECT}}"
            if marker not in raw_text:
                raise ValueError(f"Raw 请求中未找到注入标记 {marker!r}")
            parts = parse_raw_request(raw_text)
            if any(name.lower() == "host" and marker in value for name, value in parts.headers):
                raise ValueError("Raw HTTP 注入标记不能放在 Host 请求头中")
            scheme = raw_scheme.strip().lower()
            if scheme not in {"http", "https"}:
                raise ValueError("Raw scheme 只能是 http 或 https")
            recognized = {item.value for item in HttpMethod}
            template_method = HttpMethod(parts.method) if parts.method in recognized else HttpMethod.GET
            return RequestTemplate(
                method=template_method,
                raw_request=raw_text,
                raw_scheme=scheme,
                injection=InjectionPoint(location=InjectionLocation.RAW_MARKER, name="raw", marker=marker),
            )
        normalized_method = method.strip().upper()
        if normalized_method not in {item.value for item in HttpMethod}:
            raise ValueError("HTTP 方法只能是 GET、POST、PUT、PATCH 或 DELETE")
        url = url.strip()
        if not url:
            raise ValueError("URL 不能为空")
        parts = urlsplit(url)
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
            raise ValueError("URL 必须是包含 http:// 或 https:// 的完整地址")
        base_url, params = split_url_query(url)
        headers = parse_header_lines(headers_text)
        cookies = parse_cookie_lines(cookies_text)
        try:
            body_enum = BodyType(body_type)
        except ValueError as exc:
            raise ValueError(f"未知请求体类型: {body_type}") from exc
        auth_method = normalized_method
        try:
            inj_loc = InjectionLocation(location)
        except ValueError as exc:
            raise ValueError(f"未知注入位置: {location}") from exc
        injection_name = inject.strip() or (params[0].name if params else "id")
        if not injection_name:
            raise ValueError("注入参数名不能为空")
        if inj_loc in (InjectionLocation.URL_PARAM, InjectionLocation.FORM, InjectionLocation.JSON, InjectionLocation.MULTIPART):
            if inj_loc == InjectionLocation.URL_PARAM:
                if not any(param.name == injection_name for param in params):
                    params.append(KeyValue(name=injection_name, value="1"))
            elif inj_loc == InjectionLocation.FORM:
                form_fields = parse_field_lines(form_text)
                if not any(item.name == injection_name for item in form_fields):
                    form_fields.append(KeyValue(name=injection_name, value="1"))
                return RequestTemplate(
                    method=HttpMethod(auth_method), url=base_url, params=params,
                    headers=headers, cookies=cookies, body_type=BodyType.FORM,
                    form_fields=form_fields,
                    injection=InjectionPoint(location=inj_loc, name=injection_name),
                )
            elif inj_loc == InjectionLocation.JSON:
                try:
                    json_body = json.loads(json_text) if json_text.strip() else {}
                except json.JSONDecodeError as exc:
                    raise ValueError(f"JSON 请求体无效：{exc}") from exc
                if not isinstance(json_body, dict):
                    raise ValueError("JSON 请求体必须是对象 {}")
                tokens = parse_json_path(injection_name)
                from core.request import get_json_at_path, set_json_at_path

                try:
                    get_json_at_path(json_body, tokens)
                except Exception:
                    set_json_at_path(json_body, tokens, 1)
                return RequestTemplate(
                    method=HttpMethod(auth_method), url=base_url, params=params,
                    headers=headers, cookies=cookies, body_type=BodyType.JSON,
                    json_body=json_body,
                    injection=InjectionPoint(location=inj_loc, name=injection_name),
                )
            elif inj_loc == InjectionLocation.MULTIPART:
                multipart_fields = parse_field_lines(multipart_text)
                if not any(item.name == injection_name for item in multipart_fields):
                    multipart_fields.append(KeyValue(name=injection_name, value="1"))
                return RequestTemplate(
                    method=HttpMethod(auth_method), url=base_url, params=params,
                    headers=headers, cookies=cookies, body_type=BodyType.MULTIPART,
                    multipart_fields=multipart_fields,
                    injection=InjectionPoint(location=inj_loc, name=injection_name),
                )
        # generic structured defaults for body types possibly not aligned with injection
        template = RequestTemplate(
            method=HttpMethod(auth_method), url=base_url, params=params,
            headers=headers, cookies=cookies, body_type=body_enum,
            injection=InjectionPoint(location=inj_loc, name=injection_name),
        )
        if body_enum == BodyType.FORM:
            template.form_fields = parse_field_lines(form_text)
        elif body_enum == BodyType.JSON:
            try:
                data = json.loads(json_text) if json_text.strip() else {}
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON 请求体无效：{exc}") from exc
            if not isinstance(data, dict):
                raise ValueError("JSON 请求体必须是对象 {}")
            template.json_body = data
        elif body_enum == BodyType.MULTIPART:
            template.multipart_fields = parse_field_lines(multipart_text)
        return template

    def template_form_values(self) -> dict[str, Any]:
        template = self.template
        if template is None:
            return {
                "raw_mode": False, "method": "GET", "url": "", "inject": "id",
                "location": "url_param", "headers_text": "", "cookies_text": "",
                "body_type": "none", "form_text": "", "json_text": "{}",
                "multipart_text": "", "raw_text": "", "raw_marker": "{{INJECT}}",
                "raw_scheme": "https",
            }
        raw_mode = template.is_raw
        headers_text = "\n".join(f"{k}: {v}" for k, v in template.headers.items())
        cookies_text = "\n".join(f"{k}={v}" for k, v in template.cookies.items())
        form_text = "\n".join(f"{item.name}={item.value}" for item in template.form_fields)
        multipart_text = "\n".join(f"{item.name}={item.value}" for item in template.multipart_fields)
        json_text = json.dumps(template.json_body, ensure_ascii=False, indent=2) if template.json_body else "{}"
        return {
            "raw_mode": raw_mode,
            "method": template.method.value,
            "url": template.url,
            "inject": template.injection.name,
            "location": template.injection.location.value,
            "headers_text": headers_text,
            "cookies_text": cookies_text,
            "body_type": template.body_type.value,
            "form_text": form_text,
            "json_text": json_text,
            "multipart_text": multipart_text,
            "raw_text": template.raw_request or "",
            "raw_marker": template.injection.marker,
            "raw_scheme": template.raw_scheme,
        }

    # ------------------------------------------------------------- pipeline
    def compute_trace(self, payload: str) -> PayloadTrace | None:
        try:
            trace = run_pipeline(payload, self.settings.rules, self.registry)
        except TransformError as exc:
            self.feedback = f"转换失败: {exc}"
            return None
        self.last_trace = trace
        self.feedback = f"已生成 Payload（{len(trace.steps)} 条规则，{len(trace.final)} 字符）"
        return trace

    def preview_request(self, trace: PayloadTrace | None = None) -> PreparedRequest | None:
        if self.template is None:
            self.feedback = "尚未配置请求模板"
            return None
        trace = trace or self.last_trace
        if trace is None:
            self.feedback = "还没有可发送的 Payload"
            return None
        try:
            prepared = self.builder.build(self.template, trace.final)
        except RequestBuildError as exc:
            self.feedback = f"构建请求失败: {exc}"
            return None
        self.last_prepared = prepared
        return prepared

    def format_trace(self, trace: PayloadTrace | None = None) -> str:
        trace = trace or self.last_trace
        if trace is None:
            return "尚无 Payload。"
        lines = [f"原始 Payload: {trace.original}"]
        for index, step in enumerate(trace.steps, 1):
            params = json.dumps(step.params, ensure_ascii=False)
            lines.append("")
            lines.append(f"[{index}] {step.label} ({step.rule}) {params}")
            lines.append(f"  变换前: {step.before}")
            lines.append(f"  变换后: {step.after}")
        lines.append("")
        lines.append(f"最终 Payload: {trace.final}")
        if not trace.changed:
            lines.append("（原始 Payload 未改变）")
        return "\n".join(lines)

    def format_prepared(self, prepared: PreparedRequest | None = None) -> str:
        prepared = prepared or self.last_prepared
        if prepared is None:
            return "尚无请求预览。"
        lines = [
            f"{prepared.method} {prepared.url}",
            "请求头:",
        ]
        for name, value in prepared.headers:
            lines.append(f"  {name}: {value}")
        lines.append(f"正文（{len(prepared.body_text)} 字符）:")
        lines.append(prepared.body_text)
        if prepared.encoding_notes:
            lines.append("")
            lines.append("编码/传输说明:")
            lines.extend("  - " + note for note in prepared.encoding_notes)
        return "\n".join(lines)

    # ------------------------------------------------------------- rules
    def rule_specs(self):
        return self.registry.specs()

    def rule_rows(self) -> list[dict[str, Any]]:
        rows = []
        for index, config in enumerate(self.settings.rules, 1):
            rule = self.registry.get(config.name)
            label = rule.label if rule else config.name
            rows.append({
                "index": index,
                "name": config.name,
                "label": label,
                "enabled": config.enabled,
                "params": dict(config.params),
                "exists": rule is not None,
            })
        return rows

    def describe_rule_params(self, name: str) -> dict[str, Any]:
        rule = self.registry.get(name)
        if rule is None:
            return {}
        spec = rule.spec()
        params = dict(spec.defaults)
        for key in spec.params_help or {}:
            params.setdefault(key, "")
        for key in spec.required_params:
            params.setdefault(key, "")
        return params

    def add_rule(self, name: str, params: dict[str, Any] | None = None) -> bool:
        rule = self.registry.get(name)
        if rule is None:
            self.feedback = f"未知规则: {name}"
            return False
        try:
            effective = rule.resolve_params(params or {})
        except TransformError as exc:
            self.feedback = str(exc)
            return False
        self.settings.rules.append(TransformConfig(name=rule.name, enabled=True, params=effective))
        self.save_settings()
        self.feedback = f"已添加规则 {rule.name}（{rule.label}）"
        return True

    def toggle_rule(self, index: int, enabled: bool) -> bool:
        if not (1 <= index <= len(self.settings.rules)):
            return False
        self.settings.rules[index - 1].enabled = enabled
        self.save_settings()
        state = "启用" if enabled else "禁用"
        self.feedback = f"已{state}规则 #{index}: {self.settings.rules[index - 1].name}"
        return True

    def remove_rule(self, index: int) -> bool:
        if not (1 <= index <= len(self.settings.rules)):
            return False
        removed = self.settings.rules.pop(index - 1)
        self.save_settings()
        self.feedback = f"已删除规则 #{index}: {removed.name}"
        return True

    def move_rule(self, old_index: int, new_index: int) -> bool:
        total = len(self.settings.rules)
        if not (1 <= old_index <= total and 1 <= new_index <= total):
            self.feedback = f"规则序号必须在 1 到 {total} 之间"
            return False
        config = self.settings.rules.pop(old_index - 1)
        self.settings.rules.insert(new_index - 1, config)
        self.save_settings()
        self.feedback = f"已将 {config.name} 从 #{old_index} 移动到 #{new_index}"
        return True

    def update_rule_params(self, index: int, params: dict[str, Any]) -> bool:
        if not (1 <= index <= len(self.settings.rules)):
            return False
        config = self.settings.rules[index - 1]
        rule = self.registry.get(config.name)
        if rule is None:
            self.feedback = f"未知规则: {config.name}"
            return False
        merged = dict(config.params)
        merged.update(params)
        try:
            effective = rule.resolve_params(merged)
        except TransformError as exc:
            self.feedback = str(exc)
            return False
        config.params = effective
        self.save_settings()
        self.feedback = f"已更新规则 #{index} {config.name} 参数"
        return True

    def clear_rules(self) -> None:
        self.settings.rules = []
        self.save_settings()
        self.feedback = "已清空规则"

    def reload_custom(self) -> None:
        self.registry.remove_custom()
        self.custom_report = self.registry.load_custom(self.settings.custom_rules_path())
        self.warnings = [str(err) for err in self.custom_report.errors]
        self.feedback = f"已重新加载自定义规则（{len(self.registry.custom_names())} 个）"

    # ------------------------------------------------------------- settings
    def save_settings(self) -> None:
        try:
            save_settings(self.settings, self.settings_path)
        except OSError as exc:
            self.warnings.append(f"设置保存失败: {exc}")

    def update_settings(
        self,
        *,
        timeout: str,
        verify_tls: bool,
        follow_redirects: bool,
        proxy: str,
        max_response_bytes: str,
        max_display_chars: str,
        store_sensitive_history: bool,
    ) -> bool:
        try:
            new_settings = Settings.model_validate({
                **self.settings.model_dump(),
                "timeout": float(timeout),
                "verify_tls": bool(verify_tls),
                "follow_redirects": bool(follow_redirects),
                "proxy": proxy.strip() or None,
                "max_response_bytes": int(max_response_bytes),
                "max_display_chars": int(max_display_chars),
                "store_sensitive_history": bool(store_sensitive_history),
            })
        except Exception as exc:
            self.feedback = f"设置无效: {exc}"
            return False
        self.settings = new_settings
        self.sender = HttpSender(self.settings)
        self.save_settings()
        self.feedback = "设置已保存"
        return True

    # ------------------------------------------------------------- send flow
    def host_for_prepared(self, prepared: PreparedRequest) -> str:
        parts = urlsplit(prepared.url)
        return parts.netloc or prepared.url

    def needs_authorization(self, prepared: PreparedRequest) -> bool:
        if self.authorization_confirmed:
            return False
        host = self.host_for_prepared(prepared)
        return host not in self.approved_hosts

    def approve_host(self, prepared: PreparedRequest) -> None:
        self.approved_hosts.add(self.host_for_prepared(prepared))

    def send_prepared(self, prepared: PreparedRequest, trace: PayloadTrace) -> ResponseData | None:
        try:
            response = self.sender.send(prepared)
        except RequestSendError as exc:
            self.feedback = str(exc)
            return None
        history_id = None
        try:
            if self.template is not None:
                history_id = self.history.save(
                    trace=trace, template=self.template, prepared=prepared, response=response,
                )
                entry = self.history.get(history_id)
            else:
                entry = None
        except Exception as exc:
            entry = None
            self.warnings.append(f"历史保存失败: {exc}")
        self.responses.append((history_id, response, prepared, entry))
        self.feedback = f"响应 HTTP {response.status_code} · {response.elapsed_ms:.0f} ms · 历史 #{history_id}"
        return response

    # ----------------------------------------------------------- responses
    def format_response(self, response: ResponseData) -> str:
        formatted, _kind = format_response_body(response)
        lines = [
            f"HTTP {response.status_code} {response.reason_phrase}".rstrip(),
            f"{response.method} {response.url}",
            f"耗时 {response.elapsed_ms:.1f} ms · 长度 {response.length} 字符"
            + ("（已截断）" if response.truncated else ""),
            "",
            "响应头:",
        ]
        lines.extend(f"  {name}: {value}" for name, value in response.headers)
        lines.append("")
        lines.append("响应体:")
        lines.append(formatted)
        return "\n".join(lines)

    def search_response(self, response: ResponseData, query: str, *, case_sensitive: bool = False) -> str:
        if not query:
            return "请输入要搜索的文本"
        hits = search_body(response.body, query, case_sensitive=case_sensitive)
        if not hits:
            return f"未找到 {query!r}"
        lines = [f"共 {len(hits)} 处匹配："]
        for hit in hits[:200]:
            lines.append(f"  行 {hit.line_number}: {hit.line}")
        return "\n".join(lines)

    def diff_responses(self, first: ResponseData, second: ResponseData) -> str:
        return unified_body_diff(first.body, second.body)

    # ------------------------------------------------------------- history
    def history_rows(self, limit: int = 100) -> list[HistorySummary]:
        return self.history.list(limit=limit)

    def history_row_label(self, summary: HistorySummary) -> str:
        mark = " [脱敏]" if summary.redacted else ""
        return f"#{summary.id} · {summary.created_at} · {summary.method} {summary.url} · HTTP {summary.status_code} · {summary.final_payload[:40]}{mark}"

    def load_history(self, history_id: int) -> bool:
        entry = self.history.get(history_id)
        if entry is None:
            self.feedback = f"找不到历史记录 #{history_id}"
            return False
        try:
            self.template = entry.request_template()
            self.last_trace = PayloadTrace.from_dict(entry.trace)
        except Exception as exc:
            self.feedback = f"历史记录 #{history_id} 无法加载: {exc}"
            return False
        self.feedback = f"已加载历史 #{history_id}"
        if entry.request_redacted:
            self.warnings.append("该历史请求中的敏感字段已脱敏；重新发送前需要恢复真实值或开启 store_sensitive_history。")
        return True

    def load_history_for_response(self, history_id: int) -> ResponseData | None:
        entry = self.history.get(history_id)
        if entry is None:
            return None
        try:
            return entry.response_data()
        except Exception:
            return None
