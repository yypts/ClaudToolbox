"""Django Templates template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='django',
    name='Django Templates',
    language='Python',
    family='django',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7|add:7}}', '{{settings}}', '{{request}}', "{{'a'|add:'b'}}"),
    comment='{# ... #}',
    concat_pattern='{{ {a}|add:{b} }}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})（Django 模板通常不支持任意函数调用）',
    keywords=('block', 'extends', 'include', 'load', 'for', 'if', 'elif', 'else', 'endif', 'with', 'comment', 'endcomment', 'verbatim', 'endverbatim', 'autoescape', 'filter', 'csrf_token', 'url', 'static', 'csrf'),
    syntax_variants=('{{7|add:7}}', '{% if True %}x{% endif %}', '{% for x in xs %}{{ x }}{% endfor %}', '{# comment #}', '{{ settings }}'),
    sandbox_text='Django 模板语言不是 Python，默认禁止任意函数/属性调用受限；{% debug %}、自定义 filters/tags、include 与模板继承可扩大暴露面。模板内置过滤器白名单由模板引擎与版本决定。',
    filter_profile='django',
    supported_syntaxes=('mustache', 'jinja_stmt'),
)


class DjangoEngine(ProfileEngine):
    """Django Templates syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = DjangoEngine()
