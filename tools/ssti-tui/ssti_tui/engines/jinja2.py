"""Jinja2 template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='jinja2',
    name='Jinja2',
    language='Python',
    family='jinja',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', "{{7*'7'}}", "{{'a'~'b'}}", '{{config}}', '{{self}}', '{{cycler}}'),
    comment='{# ... #}',
    concat_pattern='{a} ~ {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('block', 'extends', 'include', 'macro', 'import', 'from', 'set', 'with', 'filter', 'raw', 'for', 'if', 'elif', 'else', 'endif', 'endfor', 'self', 'config', 'request', 'cycler', 'joiner', 'namespace', 'lipsum', 'dict', 'range'),
    syntax_variants=('{{7*7}}', '{{- 7*7 -}}', '{% raw %}{{7*7}}{% endraw %}', '{% set x = 7*7 %}{{ x }}', "{{ {EXPR}|attr('__class__') }}"),
    sandbox_text='SandboxedEnvironment 可限制属性/方法、过滤器白名单与不可信模板；Flask 的 config/request/self 链依赖应用上下文。宏和 include 也可能被策略禁用。',
    filter_profile='jinja',
    supported_syntaxes=('mustache', 'jinja_stmt'),
)


class Jinja2Engine(ProfileEngine):
    """Jinja2 syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = Jinja2Engine()
