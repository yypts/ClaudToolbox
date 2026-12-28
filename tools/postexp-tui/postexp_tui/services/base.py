"""Service plugin base classes.

Authored plugins in this package subclass :class:`ListedService`, which
implements the :class:`ServiceProfile` interface from per-plugin data.
"""
from __future__ import annotations

from ..models import CompatHint, ServiceProfile, VersionNote

__all__ = ["ServiceProfile", "ListedService"]


class ListedService(ServiceProfile):
    """Convenience base: subclasses provide data lists and text fields."""

    id: str = "generic"
    name: str = "Generic"
    default_port: int = 0
    auth_modes: list[str] = ["取决于应用层协议"]
    summary: str = ""
    probe_list: list[str] = []
    exec_list: list[str] = []
    write_list: list[str] = []
    persistence_list: list[str] = []
    version_text: str = ""
    prerequisites_list: list[str] = []
    limitations_text: str = ""
    sandbox_text: str = ""
    keyword_list: list[str] = []
    version_rows: list[VersionNote] = []
    compat_rows: list[CompatHint] = []

    def probe_skeletons(self) -> list[str]:
        return list(self.probe_list)

    def command_exec_vectors(self) -> list[str]:
        return list(self.exec_list)

    def write_file_vectors(self) -> list[str]:
        return list(self.write_list)

    def persistence_vectors(self) -> list[str]:
        return list(self.persistence_list)

    def version_notes(self) -> str:
        return self.version_text

    def prerequisites(self) -> list[str]:
        return list(self.prerequisites_list)

    def limitations(self) -> str:
        return self.limitations_text

    def sandbox_notes(self) -> str:
        return self.sandbox_text

    def keyword_blacklist(self) -> list[str]:
        return list(self.keyword_list)

    def version_matrix(self) -> list[VersionNote]:
        return list(self.version_rows)

    def syntax_hints(self) -> list[CompatHint]:
        return list(self.compat_rows)
