"""Built-in context plugins.

Each context lives in its own module and subclasses :class:`ContextProfile`.
"""

from __future__ import annotations

from typing import Iterable

from .base import ContextIssue, ContextProfile
from .css_value import CssValueContext
from .dom_sink import DomSinkContext
from .event_handler_attr import EventHandlerContext
from .html_attr_double import HtmlAttrDoubleContext
from .html_attr_single import HtmlAttrSingleContext
from .html_attr_unquoted import HtmlAttrUnquotedContext
from .html_text import HtmlTextContext
from .iframe_srcdoc import IframeSrcdocContext
from .js_string_double import JsStringDoubleContext
from .js_string_single import JsStringSingleContext
from .js_template_literal import JsTemplateLiteralContext
from .json_value import JsonValueContext
from .markdown import MarkdownContext
from .svg import SvgContext
from .url_attribute import UrlAttributeContext
from .xml_context import XmlContext


class DeclarativeContext(ContextProfile):
    """Context created from a YAML/JSON preset entry."""

    def __init__(self, data: dict) -> None:
        self.id = str(data.get("id", "custom_context"))
        self.name = str(data.get("name", self.id))
        self.short_name = str(data.get("short_name", self.name))
        self.category = str(data.get("category", "自定义"))
        self.description = str(data.get("description", ""))
        self.probe_skeleton = str(data.get("probe_skeleton", "{MARKER}"))
        self.close_method = str(data.get("close_method", ""))
        self.recommended_encoding = str(data.get("recommended_encoding", ""))
        self.pitfalls = str(data.get("pitfalls", ""))
        self.escape_label = str(data.get("escape_label", "上下文骨架"))
        self.probe_alt = str(data.get("probe_alt", ""))
        self.recommended_techniques = tuple(data.get("recommended_techniques", ()) or ())
        self.related_filters = tuple(data.get("related_filters", ()) or ())
        self.wrapper_prefix = str(data.get("wrapper_prefix", ""))
        self.wrapper_suffix = str(data.get("wrapper_suffix", ""))
        self._native_prefixes = tuple(data.get("native_prefixes", ()) or ())
        self._issue_when_contains = tuple(data.get("issue_when_contains", ()) or ())
        self._issue_when_prefix = tuple(data.get("issue_when_prefix", ()) or ())
        self._issue_message = str(data.get("issue_message", "当前片段与上下文语法不匹配。"))
        self._equivalent_prefix = str(data.get("equivalent_prefix", self.wrapper_prefix))
        self._equivalent_suffix = str(data.get("equivalent_suffix", self.wrapper_suffix))

    def _adapt(self, payload: str, marker: str) -> str:
        stripped = payload.lstrip()
        if any(stripped.startswith(prefix) for prefix in self._native_prefixes):
            return payload
        if self.wrapper_prefix or self.wrapper_suffix:
            return f"{self.wrapper_prefix}{payload}{self.wrapper_suffix}"
        return payload

    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        stripped = payload.lstrip()
        matched = False
        if self._issue_when_prefix and any(
            stripped.lower().startswith(item.lower()) for item in self._issue_when_prefix
        ):
            matched = True
        if self._issue_when_contains and any(
            item.lower() in payload.lower() for item in self._issue_when_contains
        ):
            matched = True
        if not matched:
            return None
        return ContextIssue(
            self._issue_message,
            f"{self._equivalent_prefix}{payload}{self._equivalent_suffix}",
            "自定义上下文规则",
        )


def load_builtin_contexts() -> list[ContextProfile]:
    return [
        HtmlTextContext(),
        HtmlAttrDoubleContext(),
        HtmlAttrSingleContext(),
        HtmlAttrUnquotedContext(),
        JsStringSingleContext(),
        JsStringDoubleContext(),
        JsTemplateLiteralContext(),
        UrlAttributeContext(),
        CssValueContext(),
        JsonValueContext(),
        XmlContext(),
        MarkdownContext(),
        SvgContext(),
        DomSinkContext(),
        EventHandlerContext(),
        IframeSrcdocContext(),
    ]


def context_ids(contexts: Iterable[ContextProfile]) -> list[str]:
    return [context.id for context in contexts]


__all__ = [
    "ContextIssue",
    "ContextProfile",
    "DeclarativeContext",
    "load_builtin_contexts",
    "context_ids",
]
