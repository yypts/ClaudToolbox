"""EJS template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='ejs',
    name='EJS',
    language='JavaScript',
    family='ejs',
    primary_open='<%=',
    primary_close='%>',
    probe_exprs=('<%= 7*7 %>', "<%= 'a' + 'b' %>", '<%= process.version %>'),
    comment='<%# ... %>',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('if', 'else', 'for', 'while', 'function', 'return', 'const', 'let', 'var', 'require', 'process', 'global', 'include', 'locals', 'escape', 'escapeXML'),
    syntax_variants=('<%= 7*7 %>', "<%= 'a' + 'b' %>", '<%- 7*7 %>', '<%# comment %>'),
    sandbox_text='EJS 默认不是沙箱，模板内 JavaScript 可访问 process/mainModule（若未禁用）；仅通过独立 vm/上下文或受限模板数据才可能隔离。',
    filter_profile='ejs_js',
    supported_syntaxes=('erb',),
)


class EjsEngine(ProfileEngine):
    """EJS syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = EjsEngine()
