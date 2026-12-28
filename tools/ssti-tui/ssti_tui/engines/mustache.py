"""Mustache template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='mustache',
    name='Mustache',
    language='Logic-less',
    family='mustache',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', '{{#x}}{{.}}{{/x}}', '{{{raw}}}', '{{! comment }}'),
    comment='{{! ... }}',
    concat_pattern='{{#concat}}{a}{b}{{/concat}}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{{name}}',
    keywords=('section', 'inverted section', 'partial', 'lambda', 'this', '{{.}}', '{{#x}}', '{{^x}}', '{{/x}}', '{{{x}}}'),
    syntax_variants=('{{7*7}}', '{{#x}}{{.}}{{/x}}', '{{^x}}empty{{/x}}', '{{{raw}}}'),
    sandbox_text='Mustache 逻辑无关，不会执行任意代码；安全边界取决于宿主提供的 lambda、partial 加载与对象方法暴露。{{{ }}} 不转义，可能产生 XSS/输出解析差异。',
    filter_profile='mustache',
    supported_syntaxes=('mustache',),
)


class MustacheEngine(ProfileEngine):
    """Mustache syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = MustacheEngine()
