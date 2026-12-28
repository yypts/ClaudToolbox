"""Template engine plugin interface and generic profile implementation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Mapping

from ..filters import build_filters
from ..models import FilterPreset
from ..syntax import context_scope_matches, convert_unsupported, scope_matches


@dataclass(frozen=True)
class EngineDefinition:
    """Declarative data for one engine plugin.

    Plugins provide data only; all behaviour lives in ``TemplateEngine`` so
    the UI and registry have a single interface to talk to.
    """

    id: str
    name: str
    language: str
    family: str
    primary_open: str
    primary_close: str
    probe_exprs: tuple[str, ...]
    comment: str
    concat_pattern: str
    attr_pattern: str
    call_pattern: str
    keywords: tuple[str, ...]
    syntax_variants: tuple[str, ...]
    sandbox_text: str
    filter_profile: str
    supported_syntaxes: tuple[str, ...] = ()
    wrap_template: str = ""
    syntax_label_text: str = ""
    filter_overrides: Mapping[str, str] = field(default_factory=dict)


class TemplateEngine(ABC):
    """Unified interface implemented by every template-engine plugin."""

    id: str
    name: str
    language: str
    family: str
    primary_open: str
    primary_close: str
    definition: EngineDefinition

    @abstractmethod
    def probe_expressions(self) -> list[str]:
        """Common probe expressions for this engine."""

    @abstractmethod
    def comment_style(self) -> str:
        """Delimiter skeleton for comments in this engine."""

    @abstractmethod
    def concat(self, a: str, b: str) -> str:
        """Concatenate two expressions using this engine's syntax."""

    @abstractmethod
    def attr_access(self, obj: str, attr: str) -> str:
        """Attribute/subscript access skeleton."""

    @abstractmethod
    def function_call(self, name: str, args: str) -> str:
        """Function/method call skeleton."""

    @abstractmethod
    def filters(self) -> list[FilterPreset]:
        """Filter/function presets for this engine."""

    @abstractmethod
    def keywords(self) -> list[str]:
        """Engine/template keywords and built-in objects."""

    @abstractmethod
    def syntax_variants(self) -> list[str]:
        """Syntax skeletons used for completion and quick reference."""

    @abstractmethod
    def sandbox_notes(self) -> str:
        """Sandbox, filter allow-list and macro/inheritance restrictions."""

    @abstractmethod
    def equivalent(self, expr: str, target_engine: "TemplateEngine") -> str | None:
        """Best-effort delimiter-level equivalent for *target_engine*."""

    @abstractmethod
    def wrap_expression(self, inner: str) -> str:
        """Wrap an expression in this engine's common output syntax."""

    @abstractmethod
    def syntax_label(self) -> str:
        """Human-readable label such as ``{{...}}`` or ``${...}``."""

    def matches_scope(self, scope: tuple[str, ...]) -> bool:
        return scope_matches(scope, self)

    def matches_context(self, scope: tuple[str, ...], context_id: str) -> bool:
        return context_scope_matches(scope, context_id)


class ProfileEngine(TemplateEngine):
    """Concrete engine implementation driven by an EngineDefinition profile."""

    def __init__(self, definition: EngineDefinition) -> None:
        self.definition = definition
        self.id = definition.id
        self.name = definition.name
        self.language = definition.language
        self.family = definition.family
        self.primary_open = definition.primary_open
        self.primary_close = definition.primary_close
        self.supported_syntaxes = tuple(definition.supported_syntaxes)
        self._filters: list[FilterPreset] | None = None

    def probe_expressions(self) -> list[str]:
        return list(self.definition.probe_exprs)

    def comment_style(self) -> str:
        return self.definition.comment

    def concat(self, a: str, b: str) -> str:
        return self.definition.concat_pattern.format(a=a, b=b)

    def attr_access(self, obj: str, attr: str) -> str:
        return self.definition.attr_pattern.format(obj=obj, attr=attr)

    def function_call(self, name: str, args: str) -> str:
        return self.definition.call_pattern.format(name=name, args=args)

    def filters(self) -> list[FilterPreset]:
        if self._filters is None:
            self._filters = build_filters(
                self.id,
                self.definition.filter_profile,
                dict(self.definition.filter_overrides),
            )
        return list(self._filters)

    def keywords(self) -> list[str]:
        return list(self.definition.keywords)

    def syntax_variants(self) -> list[str]:
        variants = list(self.definition.syntax_variants)
        if not variants:
            variants = [self.wrap_expression("{EXPR}")]
        return variants

    def sandbox_notes(self) -> str:
        notes = self.definition.sandbox_text
        extra = (
            " 通用核对项：过滤器/方法白名单、宏与模板继承/include/extends 限制、"
            "目标版本与实际沙箱配置。"
        )
        if "通用核对项" not in notes:
            notes = notes.rstrip() + extra
        return notes

    def equivalent(self, expr: str, target_engine: "TemplateEngine") -> str | None:
        if target_engine is None:
            return None
        if target_engine.id == self.id:
            return expr
        converted, changes = convert_unsupported(expr, target_engine)
        if changes:
            return converted
        # The target already accepts this syntax (or no delimiter rewrite is
        # needed); the same string is the delimiter-level equivalent.
        return expr

    def wrap_expression(self, inner: str) -> str:
        template = self.definition.wrap_template
        if template:
            return template.format(inner=inner)
        return f"{self.primary_open}{inner}{self.primary_close}"

    def syntax_label(self) -> str:
        if self.definition.syntax_label_text:
            return self.definition.syntax_label_text
        return f"{self.primary_open}...{self.primary_close}"


__all__ = ["EngineDefinition", "ProfileEngine", "TemplateEngine"]
