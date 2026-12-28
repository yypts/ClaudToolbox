"""Pebble template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='pebble',
    name='Pebble',
    language='Java',
    family='jinja',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', "{{'a'~'b'}}", "{{ 'a'|upper }}", '{{ variable }}'),
    comment='{# ... #}',
    concat_pattern='{a} ~ {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('block', 'extends', 'include', 'macro', 'import', 'set', 'for', 'if', 'elseif', 'else', 'endif', 'endfor', 'verbatim', 'endverbatim', 'filter', 'endfilter', 'raw', 'endraw', 'self', 'variable'),
    syntax_variants=('{{7*7}}', '{{- 7*7 -}}', '{% verbatim %}{{7*7}}{% endverbatim %}', '{% set x = 7*7 %}{{ x }}'),
    sandbox_text='Pebble 的沙箱与限制可通过 Extension/加载器与类访问控制实现；{% verbatim %}、宏、过滤器和方法调用是否允许取决于配置。方法/属性访问与 Java 反射可达性需按版本核对。',
    filter_profile='jinja',
    supported_syntaxes=('mustache', 'jinja_stmt'),
)


class PebbleEngine(ProfileEngine):
    """Pebble syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = PebbleEngine()
