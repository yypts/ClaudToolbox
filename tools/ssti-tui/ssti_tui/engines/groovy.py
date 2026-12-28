"""Groovy GString template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='groovy',
    name='Groovy GString',
    language='Java/Groovy',
    family='groovy',
    primary_open='${',
    primary_close='}',
    probe_exprs=('${7*7}', "${'a' + 'b'}", '${new Date()}', '${System.currentTimeMillis()}'),
    comment='// ...',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('def', 'new', 'this', 'class', 'if', 'else', 'for', 'in', 'each', 'collect', 'findAll', 'with', 'return', 'true', 'false', 'null'),
    syntax_variants=('${7*7}', "${'a' + 'b'}", '${xs.collect { it.toUpperCase() }}'),
    sandbox_text='Groovy 模板/GString 求值能力极强；SecureASTCustomizer 或 SandboxTransformer 的类/方法/包白名单可限制，但默认 GroovyShell 不具备沙箱。模板集成方是否允许任意 GString 求值需核对。',
    filter_profile='groovy',
    supported_syntaxes=('dollar',),
)


class GroovyEngine(ProfileEngine):
    """Groovy GString syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = GroovyEngine()
