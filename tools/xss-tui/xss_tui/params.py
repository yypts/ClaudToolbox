"""Parameter transport shapes (query, JSON body, form, header)."""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass


@dataclass(frozen=True)
class ParamMode:
    id: str
    name: str
    description: str

    def searchable_text(self) -> str:
        return f"{self.id} {self.name} {self.description} param 参数 形态"


PARAM_MODES: tuple[ParamMode, ...] = (
    ParamMode("raw", "原始片段", "不包装，直接显示上下文适配后的 payload。"),
    ParamMode("query", "?param=值", "生成查询串首个参数；值按 URL 编码。"),
    ParamMode("query_append", "&param=值", "生成追加查询参数；值按 URL 编码。"),
    ParamMode("json_body", "JSON body", "生成 {\"param\": \"value\"} 的 JSON 请求体形态。"),
    ParamMode("form", "表单", "生成 application/x-www-form-urlencoded 的 param=value 形态。"),
    ParamMode("header", "Header 占位", "生成 Param-Name: payload 的请求头占位形态。"),
)


def apply_param_mode(mode_id: str, param_name: str, payload: str) -> str:
    name = (param_name or "q").strip() or "q"
    if not payload:
        return ""
    if mode_id == "query":
        value = urllib.parse.quote(payload, safe="")
        return f"?{urllib.parse.quote(name, safe='')}={value}"
    if mode_id == "query_append":
        value = urllib.parse.quote(payload, safe="")
        return f"&{urllib.parse.quote(name, safe='')}={value}"
    if mode_id == "json_body":
        return json.dumps({name: payload}, ensure_ascii=False)
    if mode_id == "form":
        value = urllib.parse.quote_plus(payload, safe="")
        return f"{urllib.parse.quote_plus(name)}={value}"
    if mode_id == "header":
        return f"{name}: {payload}"
    return payload


def get_param_mode(mode_id: str) -> ParamMode:
    for mode in PARAM_MODES:
        if mode.id == mode_id:
            return mode
    return PARAM_MODES[0]


__all__ = ["ParamMode", "PARAM_MODES", "apply_param_mode", "get_param_mode"]
