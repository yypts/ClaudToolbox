"""JEXL template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='jexl',
    name='JEXL',
    language='Java',
    family='jexl',
    primary_open='${',
    primary_close='}',
    probe_exprs=('${7*7}', "${'a' + 'b'}", "${empty x ? '' : x}", "${new('java.lang.String','x')}"),
    comment='## ...',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('new', 'empty', 'size', 'in', 'not', 'and', 'or', 'if', 'else', 'var', 'return', 'function', 'true', 'false', 'null'),
    syntax_variants=('${7*7}', "${'a' + 'b'}", "${empty x ? '' : x}", "${new('java.lang.String', 'x')}"),
    sandbox_text='JEXL 权限（JexlPermissions，3.3+）与沙箱 Uberspect 可限制 new、方法调用及类访问；旧版本的 Sandbox 也限制变量与命名空间。具体版本行为需核对。',
    filter_profile='jexl',
    supported_syntaxes=('dollar',),
)


class JexlEngine(ProfileEngine):
    """JEXL syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = JexlEngine()
