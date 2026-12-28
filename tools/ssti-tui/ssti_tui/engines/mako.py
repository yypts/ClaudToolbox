"""Mako template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='mako',
    name='Mako',
    language='Python',
    family='mako',
    primary_open='${',
    primary_close='}',
    probe_exprs=('${7*7}', "${'a'+'b'}", '<% x = 7*7 %>${x}', '${self}'),
    comment='## ...',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('block', 'def', 'inherit', 'include', 'namespace', 'page', 'text', 'context', 'self', 'caller', 'capture', 'try', 'except', 'finally', 'if', 'else', 'for', 'while', 'with', 'raw'),
    syntax_variants=('${7*7}', '<% x = 7*7 %>${x}', '<%block name>x</%block>', '## comment'),
    sandbox_text='Mako 直接编译为 Python，默认拥有完整 Python 能力；可使用自定义词汇表/命名空间或受限编译环境减少暴露，但并非天然沙箱。模板源可控时风险高。',
    filter_profile='mako',
    supported_syntaxes=('dollar',),
)


class MakoEngine(ProfileEngine):
    """Mako syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = MakoEngine()
