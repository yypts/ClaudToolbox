"""Tornado template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='tornado',
    name='Tornado',
    language='Python',
    family='tornado',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', "{{'a'+'b'}}", '{{ handler.request }}'),
    comment='{# ... #}',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('raw', 'escape', 'xsrf_form_html', 'static_url', 'handler', 'request', 'current_user', 'locale', 'reverse_url', 'if', 'else', 'for', 'while', 'try', 'except', 'finally', 'set', 'include', 'extends', 'block', 'autoescape'),
    syntax_variants=('{{7*7}}', "{{'a' + 'b'}}", '{% raw escape(x) %}', '{% for x in xs %}{{ x }}{% endfor %}'),
    sandbox_text='Tornado 模板直接执行 Python 表达式，默认不是沙箱；命名空间（handler/request 等）由应用提供。模板编译与 autoescape 设置影响输出，无法阻止任意方法调用。',
    filter_profile='tornado',
    supported_syntaxes=('mustache', 'jinja_stmt'),
)


class TornadoEngine(ProfileEngine):
    """Tornado syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = TornadoEngine()
