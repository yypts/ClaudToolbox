"""Pug template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='pug',
    name='Pug',
    language='JavaScript',
    family='pug',
    primary_open='#{',
    primary_close='}',
    probe_exprs=('#{7*7}', "#{'a' + 'b'}", '!{7*7}', '#{process.version}'),
    comment='//- ...',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('if', 'else', 'unless', 'each', 'in', 'while', 'case', 'when', 'default', 'mixin', 'block', 'extends', 'include', '=', '!='),
    syntax_variants=('#{7*7}', '!{7*7}', "#{'a' + 'b'}", '//- comment'),
    sandbox_text='Pug 直接执行 JavaScript 表达式；可通过编译选项/静态分析或独立沙箱限制 globals，但默认并不是安全模板语言。with 选项（withLocals）与 globals 暴露面相关。',
    filter_profile='pug',
    supported_syntaxes=('hash_brace',),
)


class PugEngine(ProfileEngine):
    """Pug syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = PugEngine()
