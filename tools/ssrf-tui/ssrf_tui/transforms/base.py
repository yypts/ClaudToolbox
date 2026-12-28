"""Base contract for every URL transform."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar


class Transform(ABC):
    """A single, deterministic string transformation.

    The UI only ever calls ``apply`` through the registry/pipeline.  Transform
    classes carry their own knowledge hints so the reference panel can show the
    same metadata without a second hard-coded table.
    """

    id: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[str]
    description: ClassVar[str]
    applicable_when: ClassVar[list[str]] = []
    protocol_scope: ClassVar[list[str]] = ["http", "https"]
    output_protocols: ClassVar[list[str]] = ["preserve"]
    risk_note: ClassVar[str] = ""
    example: ClassVar[str] = ""
    blocked_by: ClassVar[list[str]] = []
    hint_only: ClassVar[bool] = False
    is_custom: ClassVar[bool] = False

    @abstractmethod
    def apply(self, target: str) -> str:
        """Return a transformed string; must not perform any I/O."""

    def apply_checked(self, target: str) -> tuple[str, str | None]:
        try:
            return self.apply(target), None
        except Exception as error:  # pragma: no cover - defensive UI guard
            return target, f"{type(error).__name__}: {error}"
