"""Parser-differential knowledge cards.

These are read-only reference notes, not a fingerprinting engine.  The tool
never contacts a target to decide which parser is in use.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ParserProfile:
    id: str
    label: str
    summary: str


@dataclass(frozen=True)
class ParserNote:
    id: str
    title: str
    parser_scope: list[str]
    related_assumptions: list[str]
    summary: str
    mechanism: str
    verification: str
    limitation: str
    skeleton: str = field(default="")
