"""Base contract for injection-context plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class ContextIssue:
    """A context/skeleton mismatch with a suggested syntax-only replacement."""

    message: str
    equivalent: str
    reason: str = ""


class ContextProfile(ABC):
    """Describes one injection context and how a fragment is framed in it.

    Concrete plugins live one-per-file in this package.  The UI reads these
    attributes and calls :meth:`adapt`; it never carries context syntax of its
    own.
    """

    id: str = ""
    name: str = ""
    short_name: str = ""
    category: str = ""
    description: str = ""
    probe_skeleton: str = ""
    close_method: str = ""
    recommended_encoding: str = ""
    pitfalls: str = ""
    escape_label: str = "上下文骨架"
    probe_alt: str = ""
    recommended_techniques: tuple[str, ...] = ()
    related_filters: tuple[str, ...] = ()
    wrapper_prefix: str = ""
    wrapper_suffix: str = ""

    def adapt(self, payload: str, marker: str = "{MARKER}") -> str:
        """Frame ``payload`` for this context using syntax only."""

        if payload == "":
            return self.probe_skeleton
        return self._adapt(payload, marker)

    @abstractmethod
    def _adapt(self, payload: str, marker: str) -> str:
        """Implement the context-specific framing."""

    @abstractmethod
    def compatibility_issue(self, payload: str) -> ContextIssue | None:
        """Return an issue when the fragment cannot be native to this context."""

    def equivalent(self, payload: str) -> str | None:
        issue = self.compatibility_issue(payload)
        if issue is None:
            return None
        return issue.equivalent

    def is_native(self, payload: str) -> bool:
        """Whether the fragment already carries this context's syntax."""

        if not payload:
            return False
        return self._adapt(payload, "{MARKER}") == payload

    def as_reference_row(self) -> tuple[str, str, str, str, str]:
        probe = self.probe_skeleton
        if self.probe_alt:
            probe = f"{probe}  /  旧 IE: {self.probe_alt}"
        return (
            self.name,
            probe,
            self.close_method,
            self.recommended_encoding,
            self.pitfalls,
        )
