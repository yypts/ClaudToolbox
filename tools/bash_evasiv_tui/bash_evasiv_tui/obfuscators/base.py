"""Core types for the obfuscator plugin architecture."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar


class ObfuscationError(ValueError):
    """Raised when a technique cannot be safely applied to the given command.

    The message is shown in the UI and in the step trace. It is never a shell
    error because this project never executes a command.
    """


class Obfuscator(ABC):
    """Abstract base class for every transformation technique.

    Metadata is deliberately kept on the class so that the registry can index
    techniques without instantiating the UI and without any transformation
    logic living in widgets. Subclasses only need to implement
    :meth:`obfuscate`.
    """

    id: ClassVar[str] = ""
    name: ClassVar[str] = ""
    category: ClassVar[str] = ""
    description: ClassVar[str] = ""
    example: ClassVar[str] = ""
    shell_compatibility: ClassVar[list[str]] = ["bash", "sh", "dash", "zsh"]
    applicable_when: ClassVar[list[str]] = []
    requires: ClassVar[list[str]] = []
    risk_note: ClassVar[str] = ""
    # Filter IDs whose active state makes this technique unsafe / ineffective.
    avoid_when: ClassVar[list[str]] = []
    # Optional per-filter ordering hints (lower is shown first).
    recommend_ranks: ClassVar[dict[str, int]] = {}
    # Longer, optional explanation for the quick-reference panel.
    principle: ClassVar[str] = ""

    @abstractmethod
    def obfuscate(self, command: str) -> str:
        """Return a Semantically equivalent variant of ``command``."""
        raise NotImplementedError

    def example_result(self) -> str:
        """Return this technique's example (computed fallback on demand)."""
        if self.example:
            return self.example
        return self.obfuscate("cat /etc/passwd")

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"{type(self).__name__}(id={self.id!r})"
