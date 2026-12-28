"""Smarty template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='smarty',
    name='Smarty',
    language='PHP',
    family='smarty',
    primary_open='{',
    primary_close='}',
    probe_exprs=('{7*7}', '{$smarty.version}', '{$smarty.now}'),
    comment='{* ... *}',
    concat_pattern='{a} cat {b}',
    attr_pattern='{obj}->{attr}',
    call_pattern='{name}({args})',
    keywords=('foreach', 'foreachelse', 'section', 'if', 'elseif', 'else', 'include', 'extends', 'block', 'set', 'assign', 'capture', 'literal', 'ldelim', 'rdelim', 'nocache', 'insert', 'config_load', 'function', 'call', 'smarty', 'system', 'php', 'nofilter'),
    syntax_variants=('{7*7}', '{$smarty.version}', '{$x|upper}', '{if true}{7*7}{/if}', '{$x nofilter}'),
    sandbox_text='enableSecurity() 后裸 PHP 函数、静态方法与部分修饰符受安全策略(allowed_modifiers/allowed_php_functions)限制；{php} 在 Smarty 3.1+ 默认禁用。{literal} 与 nofilter 的使用也取决于策略。',
    filter_profile='smarty',
    supported_syntaxes=('smarty',),
)


class SmartyEngine(ProfileEngine):
    """Smarty syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = SmartyEngine()
