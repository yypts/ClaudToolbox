"""Category E: context escape and output-context techniques."""

from __future__ import annotations

import html
import json
import re
from urllib.parse import quote

from .base import tech
from .helpers import MUSTACHE_RE, arithmetic_inner, regex_replace_outside, replace_mustache_expressions
from ..syntax import scan_syntax

CATEGORY = "E · 上下文逃逸"
JINJA_TWIG = ("jinja", "twig")


def _display(text: str) -> str:
    return (
        text.replace("\x00", "\\x00")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _ex(func, sample: str) -> str:
    return f"{sample} → {_display(func(sample))}"


def html_attr_escape(text: str) -> str:
    return html.escape(text, quote=True).replace("`", "&#x60;")


_JS_ESCAPES = {
    "\\": "\\\\",
    "'": "\\x27",
    '"': "\\x22",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "<": "\\x3c",
    ">": "\\x3e",
    "&": "\\x26",
    "\u2028": "\\u2028",
    "\u2029": "\\u2029",
}


def js_string_escape(text: str) -> str:
    return "".join(_JS_ESCAPES.get(char, char) for char in text)


def json_value_escape(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)[1:-1]


def url_param_escape(text: str) -> str:
    return quote(text, safe="")


def header_escape(text: str) -> str:
    def encode_char(char: str) -> str:
        code = ord(char)
        if char in "\r\n\x00" or code < 0x20 or code == 0x7F or code > 0x7E:
            return "".join(f"%{byte:02X}" for byte in char.encode("utf-8"))
        return char

    return "".join(encode_char(char) for char in text)


def number_context_escape(text: str) -> str:
    """Add an arithmetic identity to arithmetic template expressions."""

    detected = scan_syntax(text)
    if not detected:
        return text
    edits: list[tuple[int, int, str]] = []
    for item in detected:
        match = item.pattern.regex.match(text, item.start)
        if match is None:
            continue
        try:
            inner_start, inner_end = match.span("expr")
        except IndexError:
            continue
        inner = text[inner_start:inner_end]
        if not arithmetic_inner(inner):
            continue
        edits.append((inner_start, inner_end, f"({inner.strip()})+0"))
    if not edits:
        return text
    result = text
    for start, end, replacement in reversed(edits):
        result = result[:start] + replacement + result[end:]
    return result


def string_context_escape(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def filter_chain_escape(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        inner = match.group("inner").strip()
        if "|default" in inner:
            return match.group(0)
        return "{{ (" + inner + ")|default('') }}"

    return regex_replace_outside(text, MUSTACHE_RE, repl)


def inheritance_escape(text: str) -> str:
    return "{% block content %}\n" + text + "\n{% endblock %}"


def macro_context_escape(text: str) -> str:
    return "{% macro _ctx() %}\n" + text + "\n{% endmacro %}{{ _ctx() }}"


TRANSFORMS = [
    tech(
        "HtmlAttrEscape", tech_id="html_attr_escape", name="HTML 属性逃逸", category=CATEGORY,
        description="对 & < > \" ' ` 做 HTML 实体化，用于属性值内避免闭合引号。",
        func=html_attr_escape, example=_ex(html_attr_escape, 'value="{{ 7*7 }}"'),
        context_scope=("html", "html_attr"), tags=("html_context", "encoding"),
        risk_note="实体化可能在浏览器侧还原；是否仍被服务端模板引擎处理取决于执行顺序，且会破坏含引号的表达式。",
    ),
    tech(
        "JsStringEscape", tech_id="js_string_escape", name="JS 字符串逃逸", category=CATEGORY,
        description="把引号、反斜杠、尖括号、&、换行等转成 JS 转义序列。",
        func=js_string_escape, example=_ex(js_string_escape, '"{{ 7*7 }}"'),
        context_scope=("js", "html"), tags=("js_context", "encoding"),
        risk_note="转义后模板表达式内的字符串引号也会被转义，可能使表达式失效；仅用于 JS 字符串边界验证。",
    ),
    tech(
        "JsonValueEscape", tech_id="json_value_escape", name="JSON 值逃逸", category=CATEGORY,
        description="按 JSON 字符串规则转义反斜杠、双引号与控制字符，不包裹外层引号。",
        func=json_value_escape, example=_ex(json_value_escape, '{{"key":"{{7*7}}"}}')[:160],
        context_scope=("json",), tags=("json_context", "encoding"),
        risk_note="只处理 JSON 字符串值；若表达式位于 JSON 数字/布尔位置，需要先确认类型。",
    ),
    tech(
        "UrlParamEscape", tech_id="url_param_escape", name="URL 参数逃逸", category=CATEGORY,
        description="对表达式做完整百分号编码，作为单个参数值使用。",
        func=url_param_escape, example=_ex(url_param_escape, "{{7*7}}"),
        context_scope=("url_param", "header"), tags=("url_context", "encoding"),
        risk_note="编码后的文本需要服务端先解码才会被模板引擎识别；双重解码链会造成偏差。",
    ),
    tech(
        "HeaderEscape", tech_id="header_escape", name="Header 逃逸", category=CATEGORY,
        description="对 CR、LF、NUL、控制字符及非 ASCII 做百分号转义，避免 Header 值换行注入。",
        func=header_escape, example=_ex(header_escape, "{{7*7}}\r\nX-Test: 1"),
        context_scope=("header",), tags=("header_context", "encoding"),
        risk_note="这是防换行/编码处理；若目标是测试 CRLF 注入，应显式保留换行并核对代理与 HTTP 库行为。",
    ),
    tech(
        "NumberContextEscape", tech_id="number_context_escape", name="数字上下文逃逸", category=CATEGORY,
        description="对纯算术表达式内部加 (expr)+0，显式保持数值类型，如 {{7*7}} → {{(7*7)+0}}。",
        func=number_context_escape, example=_ex(number_context_escape, "{{7*7}}"),
        context_scope=("number",), tags=("number_context", "arithmetic"),
        risk_note="仅改写纯数字/运算符表达式；含变量/字符串/函数调用的表达式不会改动，避免误伤语义。",
    ),
    tech(
        "StringContextEscape", tech_id="string_context_escape", name="字符串上下文逃逸", category=CATEGORY,
        description="对反斜杠、单双引号、换行等做反斜杠转义，适用于表达式处于宿主字符串字面量中的场景。",
        func=string_context_escape, example=_ex(string_context_escape, "{{'a'}}"),
        context_scope=("string", "js", "html_attr", "filter_chain"), tags=("string_context", "encoding"),
        risk_note="转义会改变模板引擎看到的引号；仅在表达式确实要嵌入字符串字面量时使用。",
    ),
    tech(
        "FilterChainEscape", tech_id="filter_chain_escape", name="过滤器链逃逸", category=CATEGORY,
        description="把 {{ expr }} 改写为 {{ (expr)|default('') }}，建立默认过滤器链。",
        func=filter_chain_escape, example=_ex(filter_chain_escape, "{{7*7}}"),
        engine_scope=JINJA_TWIG, context_scope=("filter_chain", "macro", "html"),
        tags=("filter_chain",),
        risk_note="过滤器写法因引擎而异；default 过滤器被禁用或语法不同（如 Django 冒号参数）时不适用。",
    ),
    tech(
        "InheritanceEscape", tech_id="inheritance_escape", name="模板继承逃逸", category=CATEGORY,
        description="把当前文本放入 {% block content %}...{% endblock %} 中，形成可被继承覆盖的块。",
        func=inheritance_escape, example=_ex(inheritance_escape, "{{7*7}}"),
        engine_scope=JINJA_TWIG, context_scope=("template_inheritance", "macro"),
        tags=("inheritance", "block"),
        risk_note="需配合 extends 模板才真正参与继承；SandboxedEnvironment 可能限制 extends/include/block。",
    ),
    tech(
        "MacroContextEscape", tech_id="macro_context_escape", name="宏上下文逃逸", category=CATEGORY,
        description="定义零参宏 _ctx() 包裹当前文本并立即调用，把表达式放进宏上下文。",
        func=macro_context_escape, example=_ex(macro_context_escape, "{{7*7}}"),
        engine_scope=JINJA_TWIG, context_scope=("macro", "template_inheritance"),
        tags=("macro", "syntax"),
        risk_note="宏定义/调用可能被沙箱或策略限制；Twig 在独立文件中使用宏通常需要 import。",
    ),
]


__all__ = ["TRANSFORMS", "CATEGORY"]
