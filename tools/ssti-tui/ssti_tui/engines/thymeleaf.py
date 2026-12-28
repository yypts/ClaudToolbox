"""Thymeleaf template-engine plugin."""

from __future__ import annotations

from .base import EngineDefinition, ProfileEngine

DEFINITION = EngineDefinition(
    id='thymeleaf',
    name='Thymeleaf',
    language='Java',
    family='thymeleaf',
    primary_open='${',
    primary_close='}',
    probe_exprs=('${7*7}', '[[${7*7}]]', '__${7*7}__', "${#strings.toUpperCase('a')}", '${@someBean}'),
    comment='<!--/* ... */-->',
    concat_pattern='{a} + {b}',
    attr_pattern='{obj}.{attr}',
    call_pattern='{name}({args})',
    keywords=('th:text', 'th:utext', 'th:href', 'th:src', 'th:each', 'th:if', 'th:unless', 'th:with', 'th:replace', 'th:insert', 'th:include', 'th:fragment', 'th:block', 'th:inline', 'th:object', 'th:field', 'th:attr', 'th:onclick', '__${...}__', '[[${...}]]', '${...}', '*{...}', '#{...}', '@{...}', '~{...}'),
    syntax_variants=('${7*7}', '[[${7*7}]]', '__${7*7}__', "${#strings.toUpperCase('a')}", 'th:text="${7*7}"'),
    sandbox_text='部分 Thymeleaf 使用场景启用受限表达式求值；预处理表达式 __${...}__ 通常只在可求值的视图名/片段选择器/属性中出现。Spring EL 能力受 Spring Bean 解析、方法调用与 SecurityManager 影响，版本差异大。',
    filter_profile='thymeleaf',
    supported_syntaxes=('dollar', 'thymeleaf_inline', 'thymeleaf_preprocess', 'hash_brace'),
    syntax_label_text='${...} / [[${...}]]',
)


class ThymeleafEngine(ProfileEngine):
    """Thymeleaf syntax and sandbox profile."""

    def __init__(self) -> None:
        super().__init__(DEFINITION)


ENGINE = ThymeleafEngine()
