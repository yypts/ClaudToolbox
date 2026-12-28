"""Freemarker template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='freemarker',
    name='Freemarker',
    language='Java',
    family='freemarker',
    primary_open='${',
    primary_close='}',
    probe_exprs=('${7*7}', '<#assign x = 7*7>${x}', '${.now}', '${.version}'),
    comment='<#-- ... -->',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('assign', 'list', 'if', 'elseif', 'else', 'foreach', 'items', 'sep', 'macro', 'nested', 'return', 'include', 'import', 'function', 'global', 'local', 'setting', 'nt', 't', 'compress', 'escape', 'noescape', 'attempt', 'recover', 'visit', 'fallback', 'new'),
    syntax_variants=('${7*7}', '<#assign x = 7*7>${x}', '${7?c}', '<#-- comment -->', "${'a' + 'b'}"),
    sandbox_text='?new 是核心向量（如 Execute/ObjectConstructor），Configuration.setNewBuiltinClassResolver 可限制；TemplateClassResolver.SAFER_RESOLVER / ALLOWS_NOTHING_RESOLVER 会改变可达性。自动转义与 object_wrapper 也影响输出。',
    filter_profile='freemarker',
    supported_syntaxes=('dollar',),
)


class FreemarkerEngine(ProfileEngine):
    """Freemarker syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = FreemarkerEngine()
