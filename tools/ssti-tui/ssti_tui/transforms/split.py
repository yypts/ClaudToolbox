"""Category B: syntax splitting and object-chain placeholder techniques."""

from __future__ import annotations

import re

from .base import tech
from .helpers import (
    concat_literal_pieces,
    encode_literal_chars,
    regex_replace_outside,
    rewrite_literals,
    rewrite_outside_literals,
    safe_literal_content,
    split_content_at,
    split_content_at_all,
    split_literal_avoiding,
)

CATEGORY = "B · 语法拆分"

# Engines/families where ``+`` concatenates strings.  Splitting techniques
# intentionally declare a narrower scope so the UI can warn elsewhere.
PLUS_SCOPES = (
    "jinja",
    "freemarker",
    "thymeleaf",
    "spel",
    "ognl",
    "mvel",
    "jexl",
    "groovy",
    "erb",
    "ejs",
    "pug",
    "razor",
    "tornado",
    "mako",
)
JINJA_ONLY = ("jinja",)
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


def double_curly_split(text: str) -> str:
    return rewrite_outside_literals(
        text,
        lambda chunk: chunk.replace("{{", "{ {").replace("}}", "} }"),
    )


def tag_split(text: str) -> str:
    def adjust(chunk: str) -> str:
        for old, new in (("{%", "{ %"), ("%}", "% }"), ("<%", "< %"), ("%>", "% >")):
            chunk = chunk.replace(old, new)
        return chunk

    return rewrite_outside_literals(text, adjust)


def quote_replace(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if quote == "`" or not safe_literal_content(content, quote):
            return None
        target = '"' if quote == "'" else "'"
        if target in content:
            return None
        return f"{target}{content}{target}"

    return rewrite_literals(text, repl)


def quote_mix(text: str) -> str:
    def repl(content: str, quote: str, ordinal: int) -> str | None:
        if ordinal % 2 == 0 or quote == "`" or not safe_literal_content(content, quote):
            return None
        target = '"' if quote == "'" else "'"
        if target in content:
            return None
        return f"{target}{content}{target}"

    return rewrite_literals(text, repl)


def quote_split(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if len(content) < 2 or "\\" in content or quote in content:
            return None
        target = '"' if quote == "'" else "'" if quote == '"' else "`"
        if target in content:
            return None
        split = split_content_at(content, len(content) // 2)
        if split is None:
            return None
        first, second = split
        return f"{quote}{first}{quote} + {target}{second}{target}"

    return rewrite_literals(text, repl)


def bracket_swap(text: str) -> str:
    table = str.maketrans({"(": "[", ")": "]", "[": "(", "]": ")"})
    return rewrite_outside_literals(text, lambda chunk: chunk.translate(table))


_DOT_RE = re.compile(r"\.(?=[A-Za-z_])")


def dot_split(text: str) -> str:
    return regex_replace_outside(text, _DOT_RE, lambda _match: ".\n")


def underscore_split(text: str) -> str:
    return encode_literal_chars(
        text,
        lambda _code: "\\x5f",
        only_chars={"_"},
    )


def double_underscore_split(text: str) -> str:
    def repl(content: str, quote: str, _ordinal: int) -> str | None:
        if "__" not in content or not safe_literal_content(content, quote):
            return None
        pieces = split_content_at_all(content, "__")
        if not pieces:
            return None
        return "(" + concat_literal_pieces(pieces, quote) + ")"

    return rewrite_literals(text, repl)


def _keyword_split(needle: str):
    def apply(text: str) -> str:
        def repl(content: str, quote: str, _ordinal: int) -> str | None:
            return split_literal_avoiding(content, quote, needle)

        return rewrite_literals(text, repl)

    return apply


def _object_fill(*placeholders: str, value: str):
    def apply(text: str) -> str:
        for placeholder in placeholders:
            text = text.replace(placeholder, value)
        return text

    return apply


class_and_keyword = [
    ("class_split", "class_split", "__class__ 分段", "__class__", "__class__"),
    ("mro_split", "mro_split", "__mro__ 分段", "__mro__", "__mro__"),
    ("subclasses_split", "subclasses_split", "__subclasses__ 分段", "__subclasses__", "__subclasses__"),
    ("popen_split", "popen_split", "popen 分段", "popen", "popen"),
    ("os_split", "os_split", "os 分段", "os", "os"),
    ("subprocess_split", "subprocess_split", "subprocess 分段", "subprocess", "subprocess"),
    ("globals_split", "globals_split", "__globals__ 分段", "__globals__", "__globals__"),
    ("builtins_split", "builtins_split", "__builtins__ 分段", "__builtins__", "__builtins__"),
    ("import_split", "import_split", "import 分段", "import", "import"),
    ("eval_split", "eval_split", "eval 分段", "eval", "eval"),
    ("exec_split", "exec_split", "exec 分段", "exec", "exec"),
]

TRANSFORMS = [
    tech(
        "DoubleCurlySplit", tech_id="double_curly_split", name="双花括号拆分", category=CATEGORY,
        description="在模板分隔符的两个花括号之间插入空白：{{ → { {，}} → } }。",
        func=double_curly_split, example=_ex(double_curly_split, "{{7*7}}"),
        tags=("syntax", "keyword_bypass"),
        risk_note="多数模板词法器不接受 { { 作为分隔符；这是解析器差异探针，不能假定功能等价。",
    ),
    tech(
        "TagSplit", tech_id="tag_split", name="标签拆分", category=CATEGORY,
        description="在 {% %}、<% %> 标签起始符与括号间插入空白。",
        func=tag_split, example=_ex(tag_split, "{% raw %}x{% endraw %}"),
        tags=("syntax", "keyword_bypass"),
        risk_note="仅当引擎允许标签分隔符内有空白、而过滤器按字面量匹配时才可能绕过；通常会导致语法错误。",
    ),
    tech(
        "QuoteReplace", tech_id="quote_replace", name="引号替换", category=CATEGORY,
        description="在安全的前提下把字符串字面量的外层引号从单引号换成双引号（或反向）。",
        func=quote_replace, example=_ex(quote_replace, "{{'__class__'}}"),
        tags=("quotes", "keyword_bypass"),
        risk_note="字面量本身含目标引号或反斜杠时保持不变；转义规则由目标语言决定。",
    ),
    tech(
        "QuoteMix", tech_id="quote_mix", name="单双引号混合", category=CATEGORY,
        description="对相隔出现的字符串字面量交替使用单/双引号，避免单一引号签名。",
        func=quote_mix, example=_ex(quote_mix, "{{'a' + 'b'}}"),
        tags=("quotes", "keyword_bypass"),
        risk_note="只改写安全字面量；同一表达式内的引号风格差异可能触发某些过滤器，而非语义问题。",
    ),
    tech(
        "QuoteSplit", tech_id="quote_split", name="引号拆分", category=CATEGORY,
        description="把一个字符串字面量从中点拆成两段，并分别使用不同引号与 + 连接。",
        func=quote_split, example=_ex(quote_split, "{{'__class__'}}"),
        engine_scope=PLUS_SCOPES, tags=("quotes", "string_build", "keyword_bypass"),
        requires=("目标语言支持用 + 拼接字符串",),
        risk_note="若引号被过滤，拆分反而产生更多引号，属于冲突技术；+ 在 PHP/Twig 中不是字符串拼接。",
    ),
    tech(
        "BracketSwap", tech_id="bracket_swap", name="括号替换", category=CATEGORY,
        description="在字面量之外互换圆括号与方括号：() ↔ []。",
        func=bracket_swap, example=_ex(bracket_swap, "{{ request['__class__'] }}"),
        tags=("syntax", "bracket_bypass"),
        risk_note="互换后通常改变语义或语法；仅在同时确认索引/调用两种写法均合法的场景中使用。",
    ),
    tech(
        "DotSplit", tech_id="dot_split", name="点号拆分", category=CATEGORY,
        description="在属性访问的点号后插入换行，尝试把 obj.attr 拆成跨行形式。",
        func=dot_split, example=_ex(dot_split, "{{ request.__class__ }}"),
        engine_scope=("*",), tags=("syntax", "dot_bypass"),
        risk_note="多数表达式语言不允许在点号后直接换行；换行空白是否合法取决于解析器与所在上下文。",
    ),
    tech(
        "UnderscoreSplit", tech_id="underscore_split", name="下划线拆分（\\x5f）", category=CATEGORY,
        description="把字符串字面量内的下划线替换为 \\x5f 转义，例如 '__class__' → '\\x5f\\x5fclass\\x5f\\x5f'。",
        func=underscore_split, example=_ex(underscore_split, "{{'__class__'}}"),
        tags=("underscore_bypass", "keyword_bypass"),
        risk_note="仅作用于字符串字面量；\\xHH 在 PHP 单引号、Java、部分 Ruby 字面量中不解释，需按语言核对。",
    ),
    tech(
        "DoubleUnderscoreSplit", tech_id="double_underscore_split", name="双下划线拆分", category=CATEGORY,
        description="把字符串字面量按每个下划线切成多段，再用 + 连接，使任一片段都不含连续两个下划线。",
        func=double_underscore_split, example=_ex(double_underscore_split, "{{'__class__'}}"),
        engine_scope=PLUS_SCOPES, tags=("underscore_bypass", "keyword_bypass", "string_build"),
        requires=("目标语言支持用 + 拼接字符串",),
        risk_note="消除的是片段中的 __，并非消除所有下划线；+ 的字符串拼接语义需按引擎确认。",
    ),
]

for _cls, _id, _name, _needle, _label in class_and_keyword:
    TRANSFORMS.append(
        tech(
            _cls + "Transform", tech_id=_id, name=_name, category=CATEGORY,
            description=f"在字符串字面量中拆分 {_label} 的书写，避免该关键词作为连续子串出现。",
            func=_keyword_split(_needle), example=_ex(_keyword_split(_needle), "{{'" + _needle + "'}}"),
            engine_scope=PLUS_SCOPES, tags=("keyword_bypass", "string_build"),
            requires=("目标语言支持用 + 拼接字符串", "关键词位于字符串字面量中（裸标识符不会改变）"),
            risk_note="只处理带引号的关键词；若关键词以裸标识符出现，需先配合 |attr/下标访问把属性名放进字符串。",
        )
    )

_OBJECT_TECH = [
    ("request", "request_chain", "request 对象链", ("{OBJ}", "{REQUEST}"), "request", ("jinja", "tornado", "mako", "django", "ejs", "pug", "erb"), "Flask/Tornado 等请求上下文中的对象"),
    ("config", "config_chain", "config 对象链", ("{OBJ}", "{CONFIG}"), "config", JINJA_ONLY, "Flask/Jinja 配置对象"),
    ("self", "self_chain", "self 对象链", ("{OBJ}", "{SELF}"), "self", ("jinja", "mako", "tornado", "erb"), "模板自身/宏上下文对象"),
    ("cycler", "cycler_chain", "cycler 对象链", ("{OBJ}", "{CYCLER}"), "cycler", JINJA_ONLY, "Jinja 内置 cycler"),
    ("joiner", "joiner_chain", "joiner 对象链", ("{OBJ}", "{JOINER}"), "joiner", JINJA_ONLY, "Jinja 内置 joiner"),
    ("namespace", "namespace_chain", "namespace 对象链", ("{OBJ}", "{NAMESPACE}"), "namespace", JINJA_ONLY, "Jinja 内置 namespace"),
    ("lipsum", "lipsum_chain", "lipsum 对象链", ("{OBJ}", "{LIPSUM}"), "lipsum", JINJA_ONLY, "Jinja 内置 lipsum"),
    ("dict", "dict_chain", "dict 对象链", ("{OBJ}", "{DICT}"), "dict", JINJA_ONLY, "Jinja 内置 dict"),
    ("range", "range_chain", "range 对象链", ("{OBJ}", "{RANGE}"), "range", JINJA_ONLY, "Jinja 内置 range"),
]

for _value, _id, _name, _placeholders, _fill, _scopes, _desc in _OBJECT_TECH:
    TRANSFORMS.append(
        tech(
            _value.capitalize() + "ChainTransform", tech_id=_id, name=_name, category=CATEGORY,
            description=f"把骨架中的 {{OBJ}} 等对象占位符填为 {_fill}（{_desc}）。",
            func=_object_fill(*_placeholders, value=_fill),
            example=_ex(_object_fill(*_placeholders, value=_fill), "{{ {OBJ}.__class__ }}"),
            applicable_when="已在对象链或模板骨架中插入 {OBJ}/{REQUEST} 等占位符",
            engine_scope=_scopes, tags=("object_chain", "placeholder_fill"),
            requires=("当前模板上下文确实暴露该对象",),
            risk_note="仅填占位符，不保证当前上下文存在该对象；内置对象名本身也可能是 WAF 关键字。",
        )
    )


__all__ = ["TRANSFORMS", "CATEGORY"]
