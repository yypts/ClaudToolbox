"""ERB template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='erb',
    name='ERB',
    language='Ruby',
    family='erb',
    primary_open='<%=',
    primary_close='%>',
    probe_exprs=('<%= 7*7 %>', "<%= 'a' + 'b' %>", '<%= self %>'),
    comment='<%# ... %>',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('if', 'elsif', 'else', 'end', 'each', 'do', 'yield', 'block_given?', 'binding', 'local_variables', 'instance_variables', 'eval', 'system', 'puts', 'require', 'self'),
    syntax_variants=('<%= 7*7 %>', "<%= 'a' + 'b' %>", '<%# comment %>', '<%- 7*7 -%>'),
    sandbox_text='ERB 默认不是沙箱，可运行任意 Ruby；SafeERB/自定义 ERB 子类、eruby 沙箱或受限 Binding 才可能限制方法、常量与文件访问。',
    filter_profile='ruby',
    supported_syntaxes=('erb',),
)


class ErbEngine(ProfileEngine):
    """ERB syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = ErbEngine()
