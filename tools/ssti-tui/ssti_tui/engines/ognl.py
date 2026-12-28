"""OGNL template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='ognl',
    name='OGNL',
    language='Java',
    family='ognl',
    primary_open='%{',
    primary_close='}',
    probe_exprs=('%{7*7}', '%{#this}', '%{@java.lang.Math@abs(-1)}', '%{#context}'),
    comment='<!-- ... -->',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('#this', '#root', '#context', '#_memberAccess', '#application', '#session', '#request', '#parameters', '#attr', '@class@method', 'new', 'instanceof', 'in', 'not in'),
    syntax_variants=('%{7*7}', '%{#this}', '%{@java.lang.Math@abs(-1)}', "%{#context['x']}"),
    sandbox_text='SecurityManager/MemberAccess 是主要边界；Struts2 6.x 及以下可利用 _memberAccess 修改 allowStaticMethodAccess，7.x 则需要额外白名单与新的利用条件。纯 OGNL 独立使用时行为取决于 OgnlContext 配置。',
    filter_profile='ognl',
    supported_syntaxes=('ognl',),
)


class OgnlEngine(ProfileEngine):
    """OGNL syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = OgnlEngine()
