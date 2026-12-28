"""Context/browser/filter-aware inline completion candidates."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .contexts.base import ContextProfile
from .browsers.base import BrowserProfile
from .registry import Registry

_TRAILING_TOKEN = re.compile(r"[<A-Za-z0-9:_-]*$")


@dataclass(frozen=True)
class CompletionCandidate:
    label: str
    insert: str
    detail: str
    kind: str
    replace_start: int
    replace_end: int


class CompletionEngine:
    """Builds candidates for the current prefix, context, browser and filters."""

    def __init__(self, registry: Registry, max_results: int = 10) -> None:
        self.registry = registry
        self.max_results = max_results

    def candidates(
        self,
        text: str,
        cursor_offset: int,
        *,
        context: ContextProfile,
        browser: BrowserProfile,
        active_filters: tuple[str, ...] | set[str] | list[str] = (),
    ) -> list[CompletionCandidate]:
        cursor_offset = max(0, min(cursor_offset, len(text)))
        before = text[:cursor_offset]
        match = _TRAILING_TOKEN.search(before)
        prefix = match.group(0) if match else ""
        if not prefix:
            return []
        lower = prefix.lower()
        start = cursor_offset - len(prefix)
        filters = tuple(active_filters)

        if lower.startswith("<"):
            return self._tag_candidates(lower, text, cursor_offset, start, context, browser, filters)
        if lower.startswith("on"):
            return self._event_candidates(lower, cursor_offset, start, context, browser, filters)
        if lower.startswith(("javascript", "data", "vbscript", "blob", "srcdoc", "about", "file")):
            return self._protocol_candidates(lower, text, cursor_offset, start, context, browser, filters)
        return []

    def _tag_candidates(
        self,
        lower_prefix: str,
        text: str,
        cursor_offset: int,
        start: int,
        context: ContextProfile,
        browser: BrowserProfile,
        filters: tuple[str, ...],
    ) -> list[CompletionCandidate]:
        items: list[CompletionCandidate] = []
        for template in self.registry.templates_for(
            context.id, browser.id, filters, apply_filter_conflicts=True
        ):
            if template.kind != "tag":
                continue
            skeleton = template.skeleton
            if not skeleton.startswith("<"):
                continue
            if not skeleton.lower().startswith(lower_prefix):
                continue
            items.append(
                CompletionCandidate(
                    label=f"{template.name}  ·  {skeleton}",
                    insert=skeleton,
                    detail=template.note,
                    kind="tag",
                    replace_start=start,
                    replace_end=cursor_offset,
                )
            )
            if len(items) >= self.max_results:
                break
        return items

    def _event_candidates(
        self,
        lower_prefix: str,
        cursor_offset: int,
        start: int,
        context: ContextProfile,
        browser: BrowserProfile,
        filters: tuple[str, ...],
    ) -> list[CompletionCandidate]:
        if "filter_on_keyword" in filters:
            return []
        allowed_tags = self.registry.templates_for(
            context.id, browser.id, filters, apply_filter_conflicts=True
        )
        html_like = any(template.kind in {"tag", "attribute"} for template in allowed_tags)
        if not html_like:
            return []
        items: list[CompletionCandidate] = []
        for event in self.registry.events_for_browser(browser.id):
            if not event.name.lower().startswith(lower_prefix):
                continue
            skeleton = event.skeleton()
            items.append(
                CompletionCandidate(
                    label=f"{event.name}  ·  {skeleton}",
                    insert=skeleton,
                    detail=f"{event.category_label} · {event.trigger}",
                    kind="event",
                    replace_start=start,
                    replace_end=cursor_offset,
                )
            )
            if len(items) >= self.max_results:
                break
        return items

    def _protocol_candidates(
        self,
        lower_prefix: str,
        text: str,
        cursor_offset: int,
        start: int,
        context: ContextProfile,
        browser: BrowserProfile,
        filters: tuple[str, ...],
    ) -> list[CompletionCandidate]:
        items: list[CompletionCandidate] = []
        seen: set[str] = set()

        def add(insert: str, label: str, detail: str) -> None:
            if insert in seen:
                return
            if self.registry.skeleton_conflicts(insert, filters):
                return
            seen.add(insert)
            items.append(
                CompletionCandidate(
                    label=f"{label}  ·  {insert}",
                    insert=insert,
                    detail=detail,
                    kind="protocol",
                    replace_start=start,
                    replace_end=cursor_offset,
                )
            )

        for protocol in self.registry.protocols_for(context.id, browser.id):
            if not protocol.applies_to_browser(browser.id):
                continue
            haystacks = (protocol.name.lower(), protocol.skeleton.lower())
            if not any(
                haystack.startswith(lower_prefix) or lower_prefix in haystack
                for haystack in haystacks
            ):
                continue
            add(protocol.skeleton, protocol.name, protocol.description)
            if len(items) >= self.max_results:
                return items

        for template in self.registry.templates_for(
            context.id, browser.id, filters, apply_filter_conflicts=True
        ):
            if template.kind != "protocol":
                continue
            if not (
                template.skeleton.lower().startswith(lower_prefix)
                or template.name.lower().startswith(lower_prefix)
                or lower_prefix[:5] in template.skeleton.lower()
            ):
                continue
            add(template.skeleton, template.name, template.note)
            if len(items) >= self.max_results:
                return items

        if lower_prefix.startswith("srcdoc"):
            for template in self.registry.templates_for(
                context.id, browser.id, filters, apply_filter_conflicts=True
            ):
                if "srcdoc" in template.skeleton.lower():
                    add(template.skeleton, template.name, template.note)
                    if len(items) >= self.max_results:
                        return items
        return items


__all__ = ["CompletionCandidate", "CompletionEngine"]
