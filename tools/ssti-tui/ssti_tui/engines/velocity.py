"""Velocity template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='velocity',
    name='Velocity',
    language='Java',
    family='velocity',
    primary_open='${',
    primary_close='}',
    probe_exprs=('#set($x = 7*7)$x', "$class.inspect('java.lang.Runtime')", "#set($x = 'a')$x"),
    comment='#* ... *#',
    concat_pattern='#set($s = "{a}{b}")',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('set', 'if', 'elseif', 'else', 'end', 'foreach', 'in', 'include', 'parse', 'define', 'macro', 'stop', 'break', 'velocityCount', 'class', 'Class', 'context', 'request', 'response', 'session', 'application', 'collection', 'esc', 'math', 'date'),
    syntax_variants=('#set($x = 7*7)$x', '$x.toUpperCase()', '#foreach($v in $xs)$v#end', '#* comment *#', "$class.inspect('java.lang.Runtime')"),
    sandbox_text='SecureUberspector / introspector.restrict.* 可阻止 Class.forName、Runtime 反射与任意方法调用；$class/$Class 工具仅在 Velocity Tools 暴露时可用，ClassTool 本身也可能被禁用。',
    filter_profile='velocity',
    supported_syntaxes=(),
    wrap_template='#set($x = {inner})$x',
    syntax_label_text='#set($x = ...)$x',
)


class VelocityEngine(ProfileEngine):
    """Velocity syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = VelocityEngine()
