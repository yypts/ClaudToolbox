"""Abstract transform plugin."""

from __future__ import annotations

from abc import ABC, abstractmethod


class Transform(ABC):
    """One pure string-to-string payload mutation.

    Plugins declare scope metadata used by the recommender.  The UI never
    contains mutation logic: it calls :meth:`apply` through the registry.
    """

    id: str = ""
    name: str = ""
    category: str = "encoding"
    description: str = ""
    applicable_when: tuple[str, ...] = ()
    context_scope: tuple[str, ...] = ()
    browser_scope: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()
    risk_note: str = ""
    example: str = ""
    legacy_only: bool = False
    priority: int = 50

    @abstractmethod
    def apply(self, payload: str) -> str:
        """Return a functionally equivalent variant (syntax only)."""

    def applies_to_context(self, context_id: str) -> bool:
        return not self.context_scope or context_id in self.context_scope

    def applies_to_browser(self, browser_id: str) -> bool:
        if self.legacy_only and browser_id != "ie":
            return False
        return not self.browser_scope or browser_id in self.browser_scope

    def matches_filters(self, filters: set[str] | tuple[str, ...]) -> bool:
        return bool(set(self.applicable_when) & set(filters))

    def searchable_text(self) -> str:
        return " ".join(
            (
                self.id,
                self.name,
                self.category,
                self.description,
                " ".join(self.applicable_when),
                self.risk_note,
                self.example,
            )
        )
