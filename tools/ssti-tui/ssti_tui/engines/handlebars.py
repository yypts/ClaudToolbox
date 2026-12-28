"""Handlebars template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='handlebars',
    name='Handlebars',
    language='JavaScript',
    family='handlebars',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', '{{this}}', '{{#with this}}{{this}}{{/with}}', "{{lookup . 'x'}}"),
    comment='{{! ... }}',
    concat_pattern='{{concat {a} {b}}}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{{name {args}}}',
    keywords=('if', 'unless', 'each', 'with', 'lookup', 'log', 'blockHelperMissing', 'helperMissing', 'this', '@index', '@key', '@first', '@last', '@root', 'else'),
    syntax_variants=('{{7*7}}', '{{this}}', '{{{raw}}}', '{{#if this}}{{this}}{{/if}}', "{{lookup . 'x'}}"),
    sandbox_text='Handlebars 默认禁止任意 JavaScript 执行；helper 注册、allowProtoMethodsByDefault/allowProtoPropertiesByDefault、原型访问与 partial 加载决定攻击面。仅当应用暴露危险 helper 或关闭原型保护时才有对象访问面。',
    filter_profile='handlebars',
    supported_syntaxes=('mustache',),
)


class HandlebarsEngine(ProfileEngine):
    """Handlebars syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = HandlebarsEngine()
