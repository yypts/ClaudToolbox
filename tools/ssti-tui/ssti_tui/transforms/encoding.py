"""Category A: encoding and character-level deformation techniques."""

from __future__ import annotations

import base64
import html
import re
from urllib.parse import quote

from .base import tech
from .helpers import (
    encode_literal_chars,
    rewrite_literals,
    rewrite_outside_literals,
)

CATEGORY = "A · 编码与字符"


def _display(text: str) -> str:
    return (
        text.replace("\x00", "\\x00")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _ex(func, sample: str) -> str:
    return f"{sample} → {_display(func(sample))}"


# ---------------------------------------------------------------- A encoders
def url_encode_once(text: str) -> str:
    return quote(text, safe="")


def url_encode_double(text: str) -> str:
    return quote(quote(text, safe=""), safe="")


_PARTIAL = set("{}[]()<>'\"$#%&+=;:,/\\")


def url_encode_partial(text: str) -> str:
    # Percent-encode syntax-significant characters only; leave ordinary text.
    return "".join(f"%{ord(ch):02X}" if ch in _PARTIAL else ch for ch in text)


_UNICODE_TARGETS = set("{}[]()<>'\"$#%&*+;:,=.\\")


def unicode_escape(text: str) -> str:
    return "".join(f"\\u{ord(ch):04x}" if ch in _UNICODE_TARGETS else ch for ch in text)


_OVERLONG_TARGETS = set("{}[]()<>'\"$#*/\\")


def utf8_overlong(text: str) -> str:
    pieces: list[str] = []
    for char in text:
        code = ord(char)
        if char in _OVERLONG_TARGETS and 0 < code < 0x80:
            lead = 0xC0 | (code >> 6)
            tail = 0x80 | (code & 0x3F)
            pieces.append(f"%{lead:02X}%{tail:02X}")
        else:
            pieces.append(char)
    return "".join(pieces)


def html_entity(text: str) -> str:
    return html.escape(text, quote=True)


def hex_escape_literals(text: str) -> str:
    return encode_literal_chars(text, lambda code: f"\\x{code:02x}")


def octal_escape_literals(text: str) -> str:
    return encode_literal_chars(text, lambda code: f"\\{code:03o}")


def base64_placeholder(text: str) -> str:
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return "{BASE64:" + encoded + "}"


def case_mix(text: str) -> str:
    state = {"upper": True}

    def mix(chunk: str) -> str:
        out: list[str] = []
        for char in chunk:
            if char.isascii() and char.isalpha():
                out.append(char.upper() if state["upper"] else char.lower())
                state["upper"] = not state["upper"]
            else:
                out.append(char)
        return "".join(out)

    return rewrite_outside_literals(text, mix)


_MUSTACHE_OPEN = re.compile(r"(?<!\{)\{\{(?!\{)(?!-)")
_MUSTACHE_CLOSE = re.compile(r"(?<!-)\}\}(?!\})")
_JINJA_OPEN = re.compile(r"\{%(?!-)")
_JINJA_CLOSE = re.compile(r"(?<!-)%\}")


def whitespace_control(text: str) -> str:
    def adjust(chunk: str) -> str:
        chunk = _MUSTACHE_OPEN.sub("{{-", chunk)
        chunk = _MUSTACHE_CLOSE.sub("-}}", chunk)
        chunk = _JINJA_OPEN.sub("{%-", chunk)
        chunk = _JINJA_CLOSE.sub("-%}", chunk)
        return chunk

    return rewrite_outside_literals(text, adjust)


_SPACE_AFTER_OPEN = re.compile(r"(\{\{-?|\{%-?|\$\{|<%=|#\{|%\{|@\()[ \t]+")
_SPACE_BEFORE_CLOSE = re.compile(r"[ \t]+(\}\}|-?\}\}|-?%\}|%>|\))")
_TRIM_PAIRS = (
    (re.compile(r"(\{\{-?)[ \t]+"), r"\1"),
    (re.compile(r"[ \t]+(\}\}|-?\}\})"), r"\1"),
    (re.compile(r"(\{%-?)[ \t]+"), r"\1"),
    (re.compile(r"[ \t]+(-?%\})"), r"\1"),
    (re.compile(r"(\$\{)[ \t]+"), r"\1"),
    (re.compile(r"([ \t]+)(\})"), r"\1\2"),
    (re.compile(r"(<%=[ \t]*)"), r"\1"),
    (re.compile(r"(\{\{\{?[ \t]*)"), r"\1"),
)


def whitespace_trim(text: str) -> str:
    """Remove spaces immediately inside common template delimiters."""

    def adjust(chunk: str) -> str:
        original = chunk
        chunk = re.sub(r"(\{\{-?|\{%-?|\$\{|<%=|#\{|%\{)[ \t]+", r"\1", chunk)
        chunk = re.sub(r"[ \t]+(\}\}|-?\}\}|-?%\}|%>)", r"\1", chunk)
        chunk = re.sub(r"([ \t]+)(\})", r"\1\2", chunk)
        return chunk if chunk != original else original

    return rewrite_outside_literals(text, adjust)


def whitespace_tabs(text: str) -> str:
    return rewrite_outside_literals(text, lambda chunk: chunk.replace(" ", "\t"))


def whitespace_newline(text: str) -> str:
    return rewrite_outside_literals(text, lambda chunk: chunk.replace(" ", "\n"))


def whitespace_crlf(text: str) -> str:
    def adjust(chunk: str) -> str:
        if "\n" in chunk:
            return chunk.replace("\n", "\r\n")
        if " " in chunk:
            return chunk.replace(" ", "\r\n")
        return chunk

    return rewrite_outside_literals(text, adjust)


def whitespace_compact(text: str) -> str:
    return rewrite_outside_literals(
        text, lambda chunk: "".join(char for char in chunk if not char.isspace())
    )


_DELIMITER_TO_NUL = (
    ("{{", "{\x00{"),
    ("${", "$\x00{"),
    ("<%", "<\x00%"),
    ("#{", "#\x00{"),
    ("%{", "%\x00{"),
    ("@(", "@\x00("),
)


def null_byte(text: str) -> str:
    def adjust(chunk: str) -> str:
        for old, new in _DELIMITER_TO_NUL:
            if old in chunk:
                chunk = chunk.replace(old, new)
        return chunk

    return rewrite_outside_literals(text, adjust)


def backslash_escape_literals(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        new = content.replace("\\", "\\\\").replace(quote, "\\" + quote)
        if new == content:
            return None
        return f"{quote}{new}{quote}"

    return rewrite_literals(text, repl)


def digit_escape_literals(text: str) -> str:
    return encode_literal_chars(
        text,
        lambda code: f"\\x3{code - 48}",
        only_chars=set("0123456789"),
    )


def comment_insert(text: str) -> str:
    return text + "{#- -#}"


def raw_wrap(text: str) -> str:
    return "{% raw %}" + text + "{% endraw %}"


def set_segment(text: str) -> str:
    return "{% set _frag %}" + text + "{% endset %}{{ _frag }}"


def with_segment(text: str) -> str:
    return "{% with %}\n" + text + "\n{% endwith %}"


def filter_wrap(text: str) -> str:
    return "{% filter default('') %}\n" + text + "\n{% endfilter %}"


TRANSFORMS = [
    tech(
        "UrlEncode", tech_id="url_encode", name="URL 单次编码", category=CATEGORY,
        description="对整个模板变体做一次 UTF-8 百分号编码，适合放进查询参数或路径片段。",
        func=url_encode_once, example=_ex(url_encode_once, "{{7*7}}"),
        applicable_when="URL 参数、路径段、表单值或需要整段编码的输出点中携带表达式",
        tags=("encoding", "url_context"),
        risk_note="服务端/框架可能先解码再进入模板引擎；是否仍被识别取决于解码次数与顺序。",
    ),
    tech(
        "UrlEncodeDouble", tech_id="url_encode_double", name="URL 双重编码", category=CATEGORY,
        description="连续做两次百分号编码，制造前后端/WAF 解码次数差异。",
        func=url_encode_double, example=_ex(url_encode_double, "{{7*7}}"),
        applicable_when="疑似单次解码或双重解码差异", context_scope=("url_param",),
        tags=("encoding", "double_decode", "url_context"),
        risk_note="若后端只解码一次，模板引擎看到的是仍被编码的文本；需与目标实际解码链对照。",
    ),
    tech(
        "UrlEncodePartial", tech_id="url_encode_partial", name="URL 部分编码", category=CATEGORY,
        description="只编码括号、引号、美元符号等语法敏感字符，保留可读部分。",
        func=url_encode_partial, example=_ex(url_encode_partial, "{{'a'}}"), context_scope=("url_param", "header"),
        tags=("encoding", "url_context"),
        risk_note="部分编码依赖解析器是否先解码再解析；请先确认哪些字符会被提前解码。",
    ),
    tech(
        "UnicodeEscape", tech_id="unicode_escape", name="Unicode 编码（\\uXXXX）", category=CATEGORY,
        description="把标点与美元/花括号等语法字符替换为 Unicode 转义序列。",
        func=unicode_escape, example=_ex(unicode_escape, "{{'a'}}"),
        tags=("encoding", "keyword_bypass"),
        risk_note="\\uXXXX 只在字符串或支持该转义的位置生效；裸模板分隔符被替换后通常不再求值。",
    ),
    tech(
        "Utf8Overlong", tech_id="utf8_overlong", name="UTF-8 超长编码占位", category=CATEGORY,
        description="用历史超长 UTF-8 百分号序列替换语法字符，探测解析器对非法编码的容忍度。",
        func=utf8_overlong, example=_ex(utf8_overlong, "{{7*7}}"),
        tags=("encoding", "parser_differential"),
        risk_note="现代 HTTP 服务器/模板引擎通常拒绝超长 UTF-8；此项仅作解析差异探针，非通用绕过。",
    ),
    tech(
        "HtmlEntity", tech_id="html_entity", name="HTML 实体编码", category=CATEGORY,
        description="把 &、<、>、引号转成 HTML 实体，观察服务端是否先做实体解码。",
        func=html_entity, example=_ex(html_entity, "{{'a'}}"), context_scope=("html", "html_attr"),
        tags=("encoding", "html_context"),
        risk_note="HTML 实体通常在浏览器侧解码，不等于服务端模板解码；仅在实体解码链条存在时有意义。",
    ),
    tech(
        "HexEscape", tech_id="hex_escape", name="十六进制转义编码", category=CATEGORY,
        description="把字符串字面量内容改写为 \\xHH 形式，保留外层引号。",
        func=hex_escape_literals, example=_ex(hex_escape_literals, "{{'__class__'}}"),
        tags=("encoding", "keyword_bypass"),
        risk_note="依赖语言字符串对 \\xHH 的支持；单引号/Ruby 等字面量可能不解释该转义。",
    ),
    tech(
        "OctalEscape", tech_id="octal_escape", name="八进制转义编码", category=CATEGORY,
        description="把字符串字面量内容改写为 \\NNN 八进制转义。",
        func=octal_escape_literals, example=_ex(octal_escape_literals, "{{'__class__'}}"),
        tags=("encoding", "keyword_bypass"),
        risk_note="JavaScript 严格模式等环境禁止八进制转义；请先确认目标语言的字符串规则。",
    ),
    tech(
        "Base64Placeholder", tech_id="base64_placeholder", name="Base64 参数占位", category=CATEGORY,
        description="把当前文本整体编码为 Base64，并放入 {BASE64:...} 数据占位形态。",
        func=base64_placeholder, example=_ex(base64_placeholder, "{{7*7}}"),
        applicable_when="参数会被服务端二次解码或需要搬运不可见字符", requires=("服务端存在 Base64 解码/反序列化点",),
        tags=("encoding", "parameter"),
        risk_note="模板引擎不会自动解码 Base64；{BASE64:...} 只是参数形态占位，不代表表达式会被求值。",
    ),
    tech(
        "CaseMix", tech_id="case_mix", name="大小写混合", category=CATEGORY,
        description="在字符串字面量之外交替变换 ASCII 字母大小写。",
        func=case_mix, example=_ex(case_mix, "{{config}}"),
        tags=("keyword_bypass", "case"),
        risk_note="仅对大小写不敏感的关键字/函数/文件系统有效；大多数模板引擎与 Java/Python 标识符区分大小写。",
    ),
    tech(
        "WhitespaceControl", tech_id="whitespace_control", name="空白控制（{{- / -}}）", category=CATEGORY,
        description="为 {{ }} 与 {% %} 分隔符加 - 修饰，改变引擎的空白修剪行为。",
        func=whitespace_control, example=_ex(whitespace_control, "{{ 7*7 }}"),
        engine_scope=("jinja", "twig"), context_scope=("html", "template_inheritance", "macro"),
        tags=("syntax", "whitespace"),
        risk_note="仅支持 Jinja/Twig 风格空白控制的引擎可用（Jinja 族、Twig）；其他引擎可能解析失败。",
    ),
    tech(
        "WhitespaceTrimSpaces", tech_id="whitespace_trim_spaces", name="分隔符空白裁剪", category=CATEGORY,
        description="删除模板分隔符内侧的空格/制表符，如 {{ 7*7 }} → {{7*7}}。",
        func=whitespace_trim, example=_ex(whitespace_trim, "{{ 7*7 }}"),
        tags=("syntax", "whitespace"),
        risk_note="裁剪仅作用于分隔符相邻空白；若表达式内部空白被 WAF 作为签名，需再用制表符/换行替换。",
    ),
    tech(
        "WhitespaceTabs", tech_id="whitespace_tabs", name="制表符替换空白", category=CATEGORY,
        description="把字符串字面量之外的空格替换成制表符。",
        func=whitespace_tabs, example=_ex(whitespace_tabs, "{{ 7 * 7 }}"),
        tags=("syntax", "whitespace", "keyword_bypass"),
        risk_note="制表符在多数表达式中合法，但 HTML 文本或某些模板词法器的空白集合可能不同。",
    ),
    tech(
        "WhitespaceNewline", tech_id="whitespace_newline", name="换行替换空白", category=CATEGORY,
        description="把字符串字面量之外的空格替换为换行，用于探测空白/换行处理差异。",
        func=whitespace_newline, example=_ex(whitespace_newline, "{{ 7 * 7 }}"),
        tags=("syntax", "whitespace", "parser_differential"),
        risk_note="换行在表达式中不一定合法（如某些 Java EL/OGNL 上下文）；观察解析器是否接受。",
    ),
    tech(
        "WhitespaceCrlf", tech_id="whitespace_crlf", name="CRLF 换行", category=CATEGORY,
        description="把换行改为 CRLF；若没有换行则把空格改为 CRLF。",
        func=whitespace_crlf, example=_ex(whitespace_crlf, "{{7 * 7}}"),
        tags=("syntax", "whitespace", "parser_differential"),
        risk_note="CRLF 常用于 Header 边界测试，在模板表达式内部通常导致解析失败；需按上下文谨慎使用。",
    ),
    tech(
        "WhitespaceCompact", tech_id="whitespace_compact", name="压缩全部空白", category=CATEGORY,
        description="删除字符串字面量之外的全部空白，用于缩短变体或绕过空白过滤。",
        func=whitespace_compact, example=_ex(whitespace_compact, "{{ 7 * 7 }}"),
        tags=("short", "whitespace"),
        risk_note="会同时改变表达式之外的静态文本空白；压缩后请核对输出语义。",
    ),
    tech(
        "NullByte", tech_id="null_byte", name="空字节插入", category=CATEGORY,
        description="在模板分隔符内插入 %00/NUL 字符，探测解析器与代理对空字节的处理差异。",
        func=null_byte, example=_ex(null_byte, "{{7*7}}"),
        tags=("parser_differential",),
        risk_note="NUL 往往被服务端、WAF 或语言运行时拒绝或截断；这是差异化探针，不是稳定等价变形。",
    ),
    tech(
        "BackslashEscape", tech_id="backslash_escape", name="反斜杠转义", category=CATEGORY,
        description="在字符串字面量内转义反斜杠和当前引号，验证编译器/过滤器的去转义行为。",
        func=backslash_escape_literals, example=_ex(backslash_escape_literals, "{{'a\\'b'}}"),
        tags=("encoding", "quotes"),
        risk_note="仅处理字符串字面量；若外引号被过滤，本项不会移除引号，应改用字符串构造类技术。",
    ),
    tech(
        "DigitEscape", tech_id="digit_escape", name="数字转义", category=CATEGORY,
        description="把字符串字面量内的数字替换为 \\x3N 形式。",
        func=digit_escape_literals, example=_ex(digit_escape_literals, "{{'file7'}}"),
        applicable_when="数字被过滤且数字位于字符串字面量中", tags=("encoding", "digit_bypass"),
        risk_note="仅改写字面量内的数字；裸算术中的数字不受影响，字符串转义规则需与引擎一致。",
    ),
    tech(
        "CommentInsert", tech_id="comment_insert", name="注释插入", category=CATEGORY,
        description="在变体末尾追加空的 {#- -#} 注释标签，用于切分关键字/观察空标签过滤。",
        func=comment_insert, example=_ex(comment_insert, "{{7*7}}"),
        engine_scope=("jinja", "twig"), tags=("syntax", "keyword_bypass"),
        risk_note="仅适用于支持 {# #} 注释的 Jinja/Twig 系；追加的注释可能被 WAF 单独拦截。",
    ),
    tech(
        "RawWrap", tech_id="raw_wrap", name="{% raw %} 包裹", category=CATEGORY,
        description="把当前文本包进 {% raw %}...{% endraw %}，让该段不被模板引擎求值。",
        func=raw_wrap, example=_ex(raw_wrap, "{{7*7}}"),
        engine_scope=("jinja",), tags=("syntax", "filter_probe"),
        risk_note="raw 会阻止求值，本身不是等价变体；用于探测 raw/endraw 标签是否被过滤或反转义。",
    ),
    tech(
        "SetSegment", tech_id="set_segment", name="{% set %} 分段", category=CATEGORY,
        description="用 {% set _frag %}...{% endset %} 捕获当前文本渲染结果再输出，形成分段标签骨架。",
        func=set_segment, example=_ex(set_segment, "{{7*7}}"),
        engine_scope=("jinja", "twig"), tags=("syntax", "block"),
        risk_note="块级 set 捕获渲染后的输出；若内容本身是未求值的表达式，仍会被先求值。",
    ),
    tech(
        "WithSegment", tech_id="with_segment", name="{% with %} 分段", category=CATEGORY,
        description="把当前文本包进 {% with %}...{% endwith %} 作用域块。",
        func=with_segment, example=_ex(with_segment, "{{7*7}}"),
        engine_scope=("jinja",), tags=("syntax", "block"),
        risk_note="Jinja 族的 with 标签；Nunjucks/Pebble 等家族成员是否支持需逐一核对。",
    ),
    tech(
        "FilterWrap", tech_id="filter_wrap", name="{% filter %} 包裹", category=CATEGORY,
        description="把当前文本包进 {% filter default('') %}...{% endfilter %} 过滤器块。",
        func=filter_wrap, example=_ex(filter_wrap, "{{7*7}}"),
        engine_scope=("jinja",),
        tags=("syntax", "filter_chain", "block"),
        risk_note="过滤器块的实际输出取决于所登记过滤器；default('') 通常不改变已定义值，但以目标引擎为准。",
    ),
]


__all__ = ["TRANSFORMS", "CATEGORY"]
