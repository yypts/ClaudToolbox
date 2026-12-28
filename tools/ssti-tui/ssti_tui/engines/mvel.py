"""MVEL template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='mvel',
    name='MVEL',
    language='Java',
    family='mvel',
    primary_open='@(',
    primary_close=')',
    probe_exprs=('@(7*7)', "@(new java.lang.String('a'))", '@(Math.abs(-1))'),
    comment='// ...',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('new', 'this', 'in', 'foreach', 'for', 'if', 'else', 'import', 'import_static', 'mod', 'typeof', 'return', 'with', 'assert', 'native', 'true', 'false', 'null'),
    syntax_variants=('@(7*7)', "@(new java.lang.String('a'))", '@(foreach (v : xs) { v })'),
    sandbox_text='MVEL 的 ParserContext/ClassLoader 与反射优化器可限制类解析和方法调用；若未限制，new 与静态方法可达。模板集成方能决定表达式上下文与输入过滤。',
    filter_profile='mvel',
    supported_syntaxes=('razor',),
    syntax_label_text='@(...)',
)


class MvelEngine(ProfileEngine):
    """MVEL syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = MvelEngine()
