"""Spring EL (SpEL) template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='spel',
    name='Spring EL (SpEL)',
    language='Java',
    family='spel',
    primary_open='${',
    primary_close='}',
    probe_exprs=('${7*7}', '#{7*7}', '${T(java.lang.Math).abs(-1)}', "${'a'.concat('b')}"),
    comment='/* ... */',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('T', 'new', 'this', 'root', 'systemProperties', 'systemEnvironment', 'matches', 'instanceof', 'between', 'projection', 'selection', '#this', '#root'),
    syntax_variants=('${7*7}', '#{7*7}', '${T(java.lang.Math).abs(-1)}', "${'a'.concat('b')}", '${#this.getClass()}'),
    sandbox_text='SimpleEvaluationContext、MethodInvoker/PropertyAccessor 限制和 Spring 版本共同决定 T()/new/反射可达性；受限上下文可能禁止类型引用、构造器和方法调用。#{...} 仅在某些模板上下文中作为表达式处理。',
    filter_profile='spel',
    supported_syntaxes=('dollar', 'hash_brace'),
    syntax_label_text='${...} / #{...}',
)


class SpelEngine(ProfileEngine):
    """Spring EL (SpEL) syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = SpelEngine()
