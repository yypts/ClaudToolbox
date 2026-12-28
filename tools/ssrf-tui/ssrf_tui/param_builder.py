"""Parameter-shape builder for the parameter wrapping mode."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from urllib.parse import quote

from .url_utils import to_protocol_relative


@dataclass(frozen=True)
class ParamVariant:
    key: str
    label: str
    value: str
    description: str


def _encoded(value: str) -> str:
    return quote(value, safe="")


def build_param_variants(param_name: str, target: str) -> list[ParamVariant]:
    """Build inert parameter-shape strings for ``target``.

    The raw query variant intentionally mirrors the familiar ``?url=http://...``
    shape.  Encoded variants are provided for values containing reserved
    characters; none of these strings are ever requested.
    """

    name = (param_name or "url").strip() or "url"
    value = target.strip()
    if not value:
        return []

    encoded = _encoded(value)
    double_encoded = _encoded(encoded)
    relative = to_protocol_relative(value)
    has_relative = relative != value and relative.startswith("//")
    base64_token = base64.b64encode(value.encode("utf-8")).decode("ascii")
    hex_token = value.encode("utf-8").hex()
    json_body = json.dumps({name: value}, ensure_ascii=False, separators=(",", ":"))

    variants: list[ParamVariant] = [
        ParamVariant(
            "raw_query",
            "查询值（原始）",
            f"?{name}={value}",
            "按原样放入查询参数；值中含 & 或 # 时应改用编码形态。",
        ),
        ParamVariant(
            "encoded_query",
            "查询值（单次 URL 编码）",
            f"?{name}={encoded}",
            "参数值做一次百分号编码。",
        ),
        ParamVariant(
            "double_encoded_query",
            "查询值（双次 URL 编码）",
            f"?{name}={double_encoded}",
            "参数值做两次百分号编码，适用于双重解码链路。",
        ),
    ]
    if has_relative:
        variants.extend(
            [
                ParamVariant(
                    "protocol_relative_query",
                    "查询值（协议相对）",
                    f"?{name}={relative}",
                    "协议相对 URL；由调用方继承当前协议。",
                ),
                ParamVariant(
                    "protocol_relative_encoded_query",
                    "查询值（协议相对 + 编码）",
                    f"?{name}={_encoded(relative)}",
                    "协议相对值再做一次 URL 编码。",
                ),
            ]
        )
    variants.extend(
        [
            ParamVariant(
                "amp_query",
                "追加参数（&）",
                f"&{name}={value}",
                "已有查询串时追加参数。",
            ),
            ParamVariant(
                "array_query",
                "数组参数形态",
                f"?{name}[]={value}",
                "部分 PHP/Java 框架会把 url[] 解析为数组。",
            ),
            ParamVariant(
                "object_query",
                "对象/索引参数形态",
                f"?{name}[0]={value}",
                "部分框架会把 url[0] 解析为对象或数组元素。",
            ),
            ParamVariant(
                "json_body",
                "JSON body 占位",
                json_body,
                "JSON 字段占位；编码后的值也可直接替换字段内容。",
            ),
            ParamVariant(
                "form_body",
                "表单 body 占位",
                f"{name}={value}",
                "application/x-www-form-urlencoded 占位。",
            ),
            ParamVariant(
                "encoded_form_body",
                "表单 body（值编码）",
                f"{name}={encoded}",
                "表单值做一次 URL 编码。",
            ),
            ParamVariant(
                "header_placeholder",
                "Header 占位",
                f"{name}: {value}",
                "请求头形态占位；参数名可改为 Host 或 X-Forwarded-For 等。",
            ),
            ParamVariant(
                "base64_query",
                "Base64 参数值",
                f"?{name}={base64_token}",
                "参数值做标准 Base64，需应用侧显式解码。",
            ),
            ParamVariant(
                "hex_query",
                "十六进制参数值",
                f"?{name}=0x{hex_token}",
                "参数值做十六进制编码，需应用侧显式解码。",
            ),
        ]
    )
    return variants


def render_param_preview(
    variants: list[ParamVariant],
    *,
    param_name: str,
    target: str,
    chain_summary: str | None = None,
) -> str:
    lines: list[str] = [f"# 参数模式 · 参数名: {param_name or 'url'}"]
    if chain_summary:
        lines.append(f"# 已应用技术链: {chain_summary}")
    lines.append(f"# 当前目标值: {target}")
    lines.append("")
    for index, variant in enumerate(variants, start=1):
        lines.append(f"[{index:02d}] {variant.label}")
        lines.append(variant.value)
        lines.append(f"     {variant.description}")
        lines.append("")
    return "\n".join(lines).rstrip()
