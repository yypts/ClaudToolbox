"""Nunjucks template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='nunjucks',
    name='Nunjucks',
    language='JavaScript',
    family='jinja',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', "{{'a'~'b'}}", '{{range(0, 1)}}', "{{ 'a'|upper }}"),
    comment='{# ... #}',
    concat_pattern='{a} ~ {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('block', 'extends', 'include', 'import', 'from', 'macro', 'set', 'with', 'filter', 'raw', 'for', 'if', 'elif', 'else', 'endif', 'endfor', 'self', 'range', 'cycler', 'joiner', 'dict', 'namespace', 'ctx'),
    syntax_variants=('{{7*7}}', '{{- 7*7 -}}', '{% raw %}{{7*7}}{% endraw %}', '{% set x = 7*7 %}{{ x }}'),
    sandbox_text='Nunjucks 可用沙箱/自动转义与运行时限制；不安全的过滤器（如自定义 addFilter）与 constructor/prototype 访问会影响安全。模板加载器的 allowRemote/路径限制需核对。',
    filter_profile='jinja',
    supported_syntaxes=('mustache', 'jinja_stmt'),
)


class NunjucksEngine(ProfileEngine):
    """Nunjucks syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = NunjucksEngine()
