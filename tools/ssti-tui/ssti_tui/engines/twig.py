"""Twig template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='twig',
    name='Twig',
    language='PHP',
    family='twig',
    primary_open='{{',
    primary_close='}}',
    probe_exprs=('{{7*7}}', '{{7|abs}}', "{{'a'~'b'}}", '{{_self}}', '{{_context}}'),
    comment='{# ... #}',
    concat_pattern='{a} ~ {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('block', 'extends', 'include', 'embed', 'use', 'macro', 'import', 'from', 'set', 'with', 'filter', 'apply', 'raw', 'verbatim', 'for', 'if', 'elseif', 'else', 'endif', 'endfor', '_self', '_context', '_charset', 'constant', 'attribute', 'parent'),
    syntax_variants=('{{7*7}}', '{{- 7*7 -}}', '{% verbatim %}{{7*7}}{% endverbatim %}', '{% apply upper %}{{7*7}}{% endapply %}'),
    sandbox_text='SandboxExtension 以白名单限制 tags/filters/functions/methods/properties；filter/map 常用于回调利用，若未在白名单或函数被禁则不适用（pre-3.3.8 的 sort 技巧属已知旧版本问题）。自定义 extension 与回调行为随版本变化。',
    filter_profile='twig',
    supported_syntaxes=('mustache', 'jinja_stmt'),
)


class TwigEngine(ProfileEngine):
    """Twig syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = TwigEngine()
