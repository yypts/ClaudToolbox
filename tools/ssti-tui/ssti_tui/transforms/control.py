"""Category D: template control-structure wrappers."""

from __future__ import annotations

from .base import tech
from .helpers import MUSTACHE_RE, regex_replace_outside, replace_mustache_expressions

CATEGORY = "D · 模板控制"
JINJA = ("jinja",)
JINJA_TWIG = ("jinja", "twig")
JINJA_TWIG_DJANGO = ("jinja", "twig", "django")


def _display(text: str) -> str:
    return (
        text.replace("\x00", "\\x00")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _ex(func, sample: str) -> str:
    return f"{sample} → {_display(func(sample))}"


def if_wrap(text: str) -> str:
    return "{% if 1 %}\n" + text + "\n{% endif %}"


def for_wrap(text: str) -> str:
    return "{% for _i in range(0, 1) %}\n" + text + "\n{% endfor %}"


def macro_placeholder(text: str) -> str:
    return "{% macro _m() %}\n" + text + "\n{% endmacro %}{{ _m() }}"


def include_placeholder(text: str) -> str:
    return text.replace("{INCLUDE}", "{% include '{TEMPLATE}' %}")


def extends_placeholder(text: str) -> str:
    return text.replace("{EXTENDS}", "{% extends '{TEMPLATE}' %}")


def set_assign_placeholder(text: str) -> str:
    def repl(inner: str, counter: int) -> str:
        name = f"_v{counter}"
        return "{% set " + name + " = " + inner.strip() + " %}{{ " + name + " }}"

    return replace_mustache_expressions(text, repl)


def with_scope_placeholder(text: str) -> str:
    return "{% with %}\n" + text + "\n{% endwith %}"


def filter_block_placeholder(text: str) -> str:
    return "{% filter upper %}\n" + text + "\n{% endfilter %}"


def raw_block_placeholder(text: str) -> str:
    return "{% raw %}\n" + text + "\n{% endraw %}"


def verbatim_placeholder(text: str) -> str:
    return "{% verbatim %}\n" + text + "\n{% endverbatim %}"


TRANSFORMS = [
    tech(
        "IfWrap", tech_id="if_wrap", name="{% if %} 条件包裹", category=CATEGORY,
        description="把当前文本放入 {% if 1 %}...{% endif %} 条件块，使输出恒被求值。",
        func=if_wrap, example=_ex(if_wrap, "{{7*7}}"),
        engine_scope=JINJA_TWIG_DJANGO, context_scope=("template_inheritance", "macro", "html"),
        tags=("syntax", "block"),
        risk_note="Jinja/Twig/Django 标签语法相近但并非完全通用；某些策略禁用 if 标签或限制宏调用。",
    ),
    tech(
        "ForWrap", tech_id="for_wrap", name="{% for %} 循环包裹", category=CATEGORY,
        description="把当前文本放入只执行一次的 {% for %} 循环中（range(0, 1)）。",
        func=for_wrap, example=_ex(for_wrap, "{{7*7}}"),
        engine_scope=JINJA_TWIG, context_scope=("template_inheritance", "macro"),
        tags=("syntax", "block"),
        risk_note="Django 无 range()，需改用可迭代对象；循环变量名 _i 也可能命中下划线过滤。",
    ),
    tech(
        "MacroPlaceholder", tech_id="macro_placeholder", name="macro 占位", category=CATEGORY,
        description="定义零参宏 _m() 包裹当前文本，再立即调用它输出结果。",
        func=macro_placeholder, example=_ex(macro_placeholder, "{{7*7}}"),
        engine_scope=JINJA_TWIG, context_scope=("macro", "template_inheritance"),
        tags=("syntax", "macro"),
        risk_note="Twig 宏在独立文件中可能需要 import；某些策略限制宏定义/递归，宏名也可能成为签名。",
    ),
    tech(
        "IncludePlaceholder", tech_id="include_placeholder", name="{% include %} 占位", category=CATEGORY,
        description="把输入中的 {INCLUDE} 标记替换为 {% include '{TEMPLATE}' %} 标签。",
        func=include_placeholder, example=_ex(include_placeholder, "{INCLUDE}"),
        applicable_when="输入包含 {INCLUDE} 标记或由模板预设插入", engine_scope=JINJA_TWIG,
        tags=("syntax", "inheritance"),
        risk_note="仅替换 {INCLUDE} 标记；模板名占位 {TEMPLATE} 需自行替换，include 是否允许取决于加载器与沙箱。",
    ),
    tech(
        "ExtendsPlaceholder", tech_id="extends_placeholder", name="{% extends %} 占位", category=CATEGORY,
        description="把输入中的 {EXTENDS} 标记替换为 {% extends '{TEMPLATE}' %} 标签。",
        func=extends_placeholder, example=_ex(extends_placeholder, "{EXTENDS}"),
        applicable_when="输入包含 {EXTENDS} 标记或由模板预设插入", engine_scope=JINJA_TWIG,
        tags=("syntax", "inheritance"),
        risk_note="仅替换 {EXTENDS} 标记；继承被 SandboxedEnvironment 或加载器路径限制阻止时无效。",
    ),
    tech(
        "SetAssignPlaceholder", tech_id="set_assign_placeholder", name="{% set %} 变量赋值", category=CATEGORY,
        description="把每个 {{ expr }} 改写为 {% set _vN = expr %}{{ _vN }} 的赋值加输出形式。",
        func=set_assign_placeholder, example=_ex(set_assign_placeholder, "{{7*7}}"),
        engine_scope=JINJA_TWIG, tags=("syntax", "variable", "block"),
        risk_note="set 是赋值而非过滤绕过；宏/沙箱可能限制 set，模板中已有同名变量可能被覆盖。",
    ),
    tech(
        "WithScopePlaceholder", tech_id="with_scope_placeholder", name="{% with %} 作用域", category=CATEGORY,
        description="把当前文本包进 {% with %}...{% endwith %} 作用域块。",
        func=with_scope_placeholder, example=_ex(with_scope_placeholder, "{{7*7}}"),
        engine_scope=JINJA, tags=("syntax", "block"),
        risk_note="仅 Jinja 文档明确支持无参 with；Twig/Nunjucks/Pebble 需单独确认，Django 的 with 需要参数。",
    ),
    tech(
        "FilterBlockPlaceholder", tech_id="filter_block_placeholder", name="{% filter %} 过滤器块", category=CATEGORY,
        description="把当前文本放入 {% filter upper %}...{% endfilter %} 过滤器块，演示块级过滤器。",
        func=filter_block_placeholder, example=_ex(filter_block_placeholder, "{{7*7}}"),
        engine_scope=JINJA,
        tags=("syntax", "filter_chain", "block"),
        risk_note="upper 会改变输出结果，不是严格等价变换；替换成目标允许的过滤器前请核对白名单。",
    ),
    tech(
        "RawBlockPlaceholder", tech_id="raw_block_placeholder", name="{% raw %} 原始块", category=CATEGORY,
        description="用 {% raw %}...{% endraw %} 原始块包裹当前文本，使其不被求值。",
        func=raw_block_placeholder, example=_ex(raw_block_placeholder, "{{7*7}}"),
        engine_scope=JINJA, tags=("syntax", "block", "filter_probe"),
        risk_note="raw 会关闭求值，是非等价探针；raw/endraw 标签本身可能被过滤器拦截。",
    ),
    tech(
        "VerbatimPlaceholder", tech_id="verbatim_placeholder", name="{% verbatim %} 占位", category=CATEGORY,
        description="用 {% verbatim %}...{% endverbatim %} 包裹当前文本（Twig 写法）。",
        func=verbatim_placeholder, example=_ex(verbatim_placeholder, "{{7*7}}"),
        engine_scope=("twig",), tags=("syntax", "block", "filter_probe"),
        risk_note="verbatim 会阻止求值，非等价变体；Jinja 的对应写法是 raw。",
    ),
]


__all__ = ["TRANSFORMS", "CATEGORY"]
