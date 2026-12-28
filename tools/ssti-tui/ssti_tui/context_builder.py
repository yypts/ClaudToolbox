"""Context wrapping and parameter-shape generation (text only)."""

from __future__ import annotations

import json
import re
from urllib.parse import quote

from .models import ContextMode, ContextResult


def sanitize_param_name(value: str, default: str = "name") -> str:
    """Keep a user-entered parameter name usable in text skeletons."""

    cleaned = re.sub(r"[\r\n\x00\"'<>]", "", value or "").strip()
    cleaned = re.sub(r"\s+", "_", cleaned)
    return cleaned[:64] or default


def header_name(value: str, default: str = "X-Test") -> str:
    cleaned = sanitize_param_name(value, default=default)
    cleaned = re.sub(r"[^A-Za-z0-9-]", "-", cleaned).strip("-")
    return cleaned or default


def parameter_shapes(text: str, param_name: str) -> tuple[tuple[str, str], ...]:
    """Return query/append/JSON/form/header presentation shapes."""

    name = sanitize_param_name(param_name)
    encoded_name = quote(name, safe="")
    encoded_value = quote(text, safe="")
    header_key = header_name(name)
    json_body = json.dumps({name: text}, ensure_ascii=False)
    return (
        ("query", f"?{encoded_name}={encoded_value}"),
        ("append", f"&{encoded_name}={encoded_value}"),
        ("json body", json_body),
        ("form", f"{encoded_name}={encoded_value}"),
        ("header", f"{header_key}: {text}"),
    )


def build_context_result(
    context: ContextMode,
    text: str,
    *,
    engine_name: str = "",
    param_name: str = "name",
    param_mode: bool = False,
) -> ContextResult:
    """Build the context-specific final variant plus explanatory notes.

    JSON and URL-parameter contexts add explicit wrapping; HTML attribute and
    JS contexts show a surrounding skeleton.  Other contexts keep the raw
    variant because adding quotes there would turn the payload into inert text.
    """

    notes: list[str] = list(context.notes)
    name = sanitize_param_name(param_name)
    final = text
    wrapped = False

    if context.id == "json":
        key = name if param_mode else "key"
        final = json.dumps({key: text}, ensure_ascii=False)
        wrapped = True
        notes.insert(0, f"JSON 值包装：{key} 的字符串值已按 JSON 规则转义（引号/反斜杠/控制字符）。")
    elif context.id == "url_param":
        final = f"?{quote(name, safe='')}={quote(text, safe='')}"
        wrapped = True
        notes.insert(0, "URL 参数包装：参数值已做百分号编码；若后端只解码一次，模板引擎看到的取决于解码层。")
    elif context.id == "header":
        final = f"{header_name(name)}: {text}"
        wrapped = True
        notes.insert(0, "Header 包装：Header 值中不应包含裸 CR/LF；请核对代理与框架的 Header 解析差异。")
    elif context.id == "html_attr":
        final = f'<input value="{text}">'
        wrapped = True
        notes.insert(0, "HTML 属性包装：表达式位于双引号 value 属性内；需先判断引号类型与能否闭合。")
    elif context.id == "js":
        final = f'const x = "{text}";'
        wrapped = True
        notes.insert(0, "JS 字符串包装：表达式位于双引号 JS 字符串内；服务端模板求值与浏览器 JS 解析是两条链路。")
    elif param_mode:
        final = f"?{quote(name, safe='')}={quote(text, safe='')}"
        wrapped = True
        notes.insert(0, "参数模式：最终变体已包装为查询参数；其他参数形态（&、JSON、表单、Header）见下方列表。")
    else:
        notes.insert(0, "未加额外包装：请结合上下文说明选择引号/编码/转义技术。")

    shapes = parameter_shapes(text, name)
    if param_mode:
        notes.append("参数模式提示：参数名与值均为文本骨架，不发送请求；{ 与 } 是否被编码取决于所选上下文。")
    if not engine_name:
        notes.append("当前引擎未记录；请核对语法与过滤器兼容性。")

    return ContextResult(
        context=context,
        final_text=final,
        notes=tuple(notes),
        parameter_shapes=shapes,
        wrapped=wrapped,
    )


__all__ = [
    "build_context_result",
    "header_name",
    "parameter_shapes",
    "sanitize_param_name",
]
