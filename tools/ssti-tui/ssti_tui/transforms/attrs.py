"""Category C: attribute, function and filter substitution techniques."""

from __future__ import annotations

import re

from .base import tech
from .helpers import (
    MUSTACHE_RE,
    concat_literal_pieces,
    regex_replace_outside,
    rewrite_literals,
    split_content_at,
)

CATEGORY = "C · 属性与函数替代"
PYTHON_SCOPES = ("jinja", "tornado", "mako")
JINJA_TWIG = ("jinja", "twig")
PLUS_SCOPES = (
    "jinja", "freemarker", "thymeleaf", "spel", "ognl", "mvel",
    "jexl", "groovy", "erb", "ejs", "pug", "razor", "tornado", "mako",
)


def _display(text: str) -> str:
    return (
        text.replace("\x00", "\\x00")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _ex(func, sample: str) -> str:
    return f"{sample} → {_display(func(sample))}"


_DOT_ATTR = re.compile(r"\.(?P<attr>[A-Za-z_][A-Za-z0-9_]*)")
_SUBSCRIPT_STRING = re.compile(r"\[\s*(?P<quote>['\"])(?P<key>[A-Za-z_][A-Za-z0-9_]*)(?P=quote)\s*\]")


def bracket_access(text: str) -> str:
    return regex_replace_outside(
        text, _DOT_ATTR, lambda match: "['" + match.group("attr") + "']"
    )


def attr_filter(text: str) -> str:
    result = regex_replace_outside(
        text, _DOT_ATTR, lambda match: "|attr('" + match.group("attr") + "')"
    )
    return regex_replace_outside(
        result,
        _SUBSCRIPT_STRING,
        lambda match: "|attr('" + match.group("key") + "')",
    )


def getattr_placeholder(text: str) -> str:
    return regex_replace_outside(
        text,
        _DOT_ATTR,
        lambda match: ".__getattribute__('" + match.group("attr") + "')",
    )


def dict_key_access(text: str) -> str:
    return regex_replace_outside(
        text,
        _SUBSCRIPT_STRING,
        lambda match: ".get('" + match.group("key") + "')",
    )


_ARRAY_INDEX = re.compile(r"\[\s*(?P<index>\d+)\s*\]")


def array_index(text: str) -> str:
    return regex_replace_outside(
        text, _ARRAY_INDEX, lambda match: "[ " + match.group("index") + " ]"
    )


_SLICE_RE = re.compile(
    r"(?P<obj>[A-Za-z_][A-Za-z0-9_.]*)\[\s*(?P<start>[^\[\]:]*?)\s*:\s*(?P<stop>[^\[\]:]*?)\s*\]"
)


def string_slice(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        start = match.group("start").strip() or "None"
        stop = match.group("stop").strip() or "None"
        return f"{match.group('obj')}.__getitem__(slice({start}, {stop}))"

    return regex_replace_outside(text, _SLICE_RE, repl)


def format_concat(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if len(content) < 2 or "\\" in content or "'" in content:
            return None
        split = split_content_at(content, len(content) // 2)
        if split is None:
            return None
        first, second = split
        return "'{}{}'.format('" + first + "', '" + second + "')"

    return rewrite_literals(text, repl)


def replace_concat(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if len(content) < 2 or any(bad in content for bad in ("'", "\\", "@")):
            return None
        return "'@@" + content + "@@'.replace('@', '')"

    return rewrite_literals(text, repl)


def join_concat(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if not content or "'" in content or "\\" in content:
            return None
        chars = ", ".join(repr(char) for char in content)
        return "''.join([" + chars + "])"

    return rewrite_literals(text, repl)


def map_chain(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if not content or "'" in content or "\\" in content:
            return None
        return f"('{content}'|list|map('string')|join)"

    return rewrite_literals(text, repl)


def selectattr_chain(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if not content or "'" in content or "\\" in content:
            return None
        return f"('{content}'|list|select('string')|join)"

    return rewrite_literals(text, repl)


def string_concat(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if len(content) < 2 or "\\" in content or quote in content:
            return None
        split = split_content_at(content, len(content) // 2)
        if split is None:
            return None
        return concat_literal_pieces(list(split), quote)

    return rewrite_literals(text, repl)


def default_fallback(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        inner = match.group("inner")
        if "|default" in inner:
            return match.group(0)
        return "{{ " + inner.strip() + "|default('') }}"

    return regex_replace_outside(text, MUSTACHE_RE, repl)


def safe_raw(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        inner = match.group("inner").strip()
        if "|safe" in inner:
            return match.group(0)
        return "{{ (" + inner + ")|safe }}"

    return regex_replace_outside(text, MUSTACHE_RE, repl)


def lower_upper(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if not content.isascii() or "\\" in content or quote in content or "'" in content:
            return None
        if content.islower():
            return f"'{content.upper()}'.lower()"
        if content.isupper():
            return f"'{content.lower()}'.upper()"
        return None

    return rewrite_literals(text, repl)


def reverse_transform(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if len(content) < 2 or "'" in content or "\\" in content or quote in content:
            return None
        return f"({quote}{content[::-1]}{quote}[::-1])"

    return rewrite_literals(text, repl)


def trim_transform(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if not content or content != content.strip():
            return None
        if "'" in content or "\\" in content or quote in content:
            return None
        return f"({quote}{content}{quote}.strip())"

    return rewrite_literals(text, repl)


def length_probe(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        inner = match.group("inner").strip()
        if "|length" in inner:
            return match.group(0)
        return "{{ (" + inner + ")|length }}"

    return regex_replace_outside(text, MUSTACHE_RE, repl)


TRANSFORMS = [
    tech(
        "StringConcat", tech_id="string_concat", name="字符串拼接", category=CATEGORY,
        description="把字符串字面量从中点拆成两段同引号字面量并用 + 连接，避免原字符串整体出现。",
        func=string_concat, example=_ex(string_concat, "{{'__class__'}}"),
        engine_scope=PLUS_SCOPES, tags=("string_build", "quotes", "keyword_bypass"),
        requires=("目标语言支持用 + 拼接字符串",),
        risk_note="拆分仍使用引号；若引号被全部过滤则不能单独解决问题。+ 在 PHP/Twig 中不是字符串拼接，需改用 ~ 或 .",
    ),
    tech(
        "BracketAccess", tech_id="bracket_access", name="[] 下标访问", category=CATEGORY,
        description="把 obj.attr 改写为 obj['attr']，使用方括号+字符串下标访问同一属性。",
        func=bracket_access, example=_ex(bracket_access, "{{ request.__class__ }}"),
        tags=("dot_bypass", "underscore_bypass", "attr_access"),
        requires=("目标语言/引擎支持方括号下标读取该属性",),
        risk_note="属性在 Python 对象上不一定能通过 __getitem__ 读取；方括号本身也可能被过滤。",
    ),
    tech(
        "AttrFilter", tech_id="attr_filter", name="|attr 过滤器占位", category=CATEGORY,
        description="把 .attr 或 ['attr'] 改写为 Jinja 的 |attr('attr') 过滤器链。",
        func=attr_filter, example=_ex(attr_filter, "{{ request.__class__ }}"),
        engine_scope=("jinja",), tags=("underscore_bypass", "dot_bypass", "attr_access"),
        risk_note="Twig 使用 attribute()/attribute 而非 |attr；该变换也会把任意 ['key'] 下标改成 |attr，作用于字典/列表时可能改变语义。Jinja 沙箱可能禁用 attr。",
    ),
    tech(
        "GetattrPlaceholder", tech_id="getattr_placeholder", name="getattr 占位", category=CATEGORY,
        description="把 .attr 改写为 .__getattribute__('attr')，通过 Python 属性协议访问。",
        func=getattr_placeholder, example=_ex(getattr_placeholder, "{{ request.__class__ }}"),
        engine_scope=PYTHON_SCOPES, tags=("underscore_bypass", "attr_access"),
        risk_note="生成结果含 __getattribute__ 与引号，可能触发下划线/引号过滤；沙箱可限制该方法。",
    ),
    tech(
        "DictKeyAccess", tech_id="dict_key_access", name="字典键访问", category=CATEGORY,
        description="把 ['key'] 写成 .get('key')，使用字典读取方法访问同名键。",
        func=dict_key_access, example=_ex(dict_key_access, "{{ request['__class__'] }}"),
        tags=("bracket_bypass", "attr_access"),
        risk_note=".get() 在键缺失时返回 None 而非抛错，严格语义与下标不同；属性对象通常没有 get。",
    ),
    tech(
        "ArrayIndex", tech_id="array_index", name="数组索引", category=CATEGORY,
        description="在方括号索引内添加空白（[0] → [ 0 ]），探测索引空白处理差异。",
        func=array_index, example=_ex(array_index, "{{ obj[0] }}"),
        tags=("bracket_bypass", "whitespace"),
        risk_note="若数字本身被过滤，本项无效；部分模板语言不允许索引内含空白。",
    ),
    tech(
        "StringSlice", tech_id="string_slice", name="字符串切片替代", category=CATEGORY,
        description="把 obj[a:b] 改写为 obj.__getitem__(slice(a, b))，用显式切片对象调用。",
        func=string_slice, example=_ex(string_slice, "{{ xs[0:3] }}"),
        engine_scope=PYTHON_SCOPES, tags=("attr_access", "bracket_bypass"),
        risk_note="仅在 Python 表达式语义下等价；沙箱可能禁止 __getitem__/slice，且含括号/下划线关键字。",
    ),
    tech(
        "FormatConcat", tech_id="format_concat", name="format 拼接", category=CATEGORY,
        description="把字符串字面量拆成两段并用 .format 重新构造，避免原字面量整体出现。",
        func=format_concat, example=_ex(format_concat, "{{'__class__'}}"),
        engine_scope=PYTHON_SCOPES, tags=("quotes", "string_build"),
        risk_note="依赖 str.format 可用；Jinja 沙箱常限制 .format，Java/JS 等语言需改用 format/模板字符串。",
    ),
    tech(
        "ReplaceConcat", tech_id="replace_concat", name="replace 拼接", category=CATEGORY,
        description="用 '@@'+原文+'@@' 再 .replace('@','') 重构字符串，使原文不能按字面匹配。",
        func=replace_concat, example=_ex(replace_concat, "{{'__class__'}}"),
        engine_scope=PYTHON_SCOPES, tags=("string_build", "quotes"),
        risk_note="依赖 str.replace 可用；入参中原本含 @ 时不变，跨语言移植时要注意 replace 全局/单次语义。",
    ),
    tech(
        "JoinConcat", tech_id="join_concat", name="join 拼接", category=CATEGORY,
        description="把字符串字面量拆成单字符列表并用 ''.join([...]) 重组。",
        func=join_concat, example=_ex(join_concat, "{{'__class__'}}"),
        engine_scope=PYTHON_SCOPES, tags=("string_build", "quotes"),
        risk_note="依赖 ''.join 与列表字面量；变体较长，可能触发长度限制，且引号/逗号较多。",
    ),
    tech(
        "MapChain", tech_id="map_chain", name="map 链", category=CATEGORY,
        description="把字符串字面量放入 '...'|list|map('string')|join 的 Jinja 过滤器链。",
        func=map_chain, example=_ex(map_chain, "{{'__class__'}}"),
        engine_scope=("jinja",), tags=("filter_chain", "string_build"),
        risk_note="依赖 Jinja/家族实现中的 string 过滤器与 map；沙箱禁用过滤器时无效，Twig 语法不同。",
    ),
    tech(
        "SelectattrChain", tech_id="selectattr_chain", name="selectattr 链", category=CATEGORY,
        description="用 '...'|list|select('string')|join 生成选择链骨架；对象场景请将 select 改为 selectattr('ATTR')。",
        func=selectattr_chain, example=_ex(selectattr_chain, "{{'__class__'}}"),
        engine_scope=("jinja",), tags=("filter_chain", "string_build"),
        risk_note="字符串场景用的是 select 测试，不是 selectattr；对象列表需手工改写为 selectattr('ATTR') 并确认属性存在。",
    ),
    tech(
        "DefaultFallback", tech_id="default_fallback", name="default 兜底", category=CATEGORY,
        description="在 {{ expr }} 末尾追加 |default('')，避免缺失值报错并注册过滤器链路。",
        func=default_fallback, example=_ex(default_fallback, "{{7*7}}"),
        engine_scope=JINJA_TWIG, context_scope=("filter_chain", "html", "string"),
        tags=("filter_chain",),
        risk_note="default 参数语法因引擎不同（Twig 无冒号变体）；此变换按 Jinja/Twig 写法生成。",
    ),
    tech(
        "SafeRaw", tech_id="safe_raw", name="safe/raw 输出", category=CATEGORY,
        description="给 {{ expr }} 加 |safe，关闭自动转义；Twig 对应 |raw。",
        func=safe_raw, example=_ex(safe_raw, "{{7*7}}"),
        engine_scope=("jinja", "django"), context_scope=("html", "html_attr"),
        tags=("filter_chain", "html_context"),
        risk_note="|safe 只影响输出转义，不改变求值结果；Twig 应使用 |raw，Django 的 |safe 行为需按 autoescape 配置核对。",
    ),
    tech(
        "LowerUpper", tech_id="lower_upper", name="lower/upper 变换", category=CATEGORY,
        description="对全小写或全大写的安全字符串字面量包上 .lower()/.upper()，例如 'ABC'.lower()。",
        func=lower_upper, example=_ex(lower_upper, "{{'__CLASS__'}}"),
        engine_scope=PYTHON_SCOPES, tags=("string_build", "case"),
        risk_note="仅处理全大写或全小写 ASCII 字面量；.lower()/.upper() 的可用性与沙箱允许性需核对。",
    ),
    tech(
        "ReverseTransform", tech_id="reverse_transform", name="reverse 反转构造", category=CATEGORY,
        description="把字符串字面量反转，再用 [::-1] 还原为原值，避免原顺序子串出现。",
        func=reverse_transform, example=_ex(reverse_transform, "{{'abc'}}"),
        engine_scope=PYTHON_SCOPES, tags=("string_build", "keyword_bypass"),
        risk_note="依赖 Python 切片 [::-1]；JS/Java 需改为 split/reverse/join 或 StringBuilder，且含方括号。",
    ),
    tech(
        "TrimTransform", tech_id="trim_transform", name="trim 去空白构造", category=CATEGORY,
        description="对首尾无空白的字符串字面量包上 .strip()，形成等价的值构造点。",
        func=trim_transform, example=_ex(trim_transform, "{{'abc'}}"),
        engine_scope=PYTHON_SCOPES, tags=("string_build", "trim"),
        risk_note="仅当字面量首尾本来无空白时才等价；依赖 .strip() 可用。",
    ),
    tech(
        "LengthProbe", tech_id="length_probe", name="length 探测", category=CATEGORY,
        description="在 {{ expr }} 中追加 |length，得到长度探测骨架（非等价变形）。",
        func=length_probe, example=_ex(length_probe, "{{ variable }}"),
        engine_scope=JINJA_TWIG, context_scope=("filter_chain",),
        tags=("filter_chain", "probe"),
        risk_note="length 会改变返回值，是探测技术而非功能等效变体；目标过滤器被禁或变量未定义时不适用。",
    ),
]


__all__ = ["TRANSFORMS", "CATEGORY"]
