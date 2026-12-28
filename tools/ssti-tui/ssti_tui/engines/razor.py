"""Razor template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='razor',
    name='Razor',
    language='C#',
    family='razor',
    primary_open='@(',
    primary_close=')',
    probe_exprs=('@(7*7)', '@{ var x = 7*7; }', '@DateTime.Now', '@(1 + 2)'),
    comment='@* ... *@',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('model', 'using', 'namespace', 'foreach', 'for', 'if', 'else', 'switch', 'case', 'section', 'RenderBody', 'RenderSection', 'Html', 'Raw', 'Encode', 'ViewBag', 'ViewData', 'TempData', 'inject', 'functions', 'inherits'),
    syntax_variants=('@(7*7)', '@{ var x = 7*7; }', '@DateTime.Now', '@* comment *@'),
    sandbox_text='Razor 模板在编译期生成 C# 并拥有 .NET 运行时能力；RazorLight/RazorEngine 的沙箱与程序集/命名空间白名单、模板来源可信度决定风险。仅允许安全模板来源时才可限制。',
    filter_profile='csharp',
    supported_syntaxes=('razor',),
)


class RazorEngine(ProfileEngine):
    """Razor syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = RazorEngine()
