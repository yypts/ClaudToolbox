"""Load parser profiles and select notes for the current hypothesis."""

from __future__ import annotations

from . import apache, generic, iis, nginx, php_fpm
from .base import ParserNote, ParserProfile

PROFILES: list[ParserProfile] = [
    ParserProfile(
        id="php",
        label="PHP 解释器",
        summary="关注 PHP 扩展名处理器、cgi.fix_pathinfo 与 user_ini 行为；实际 Web 服务器仍决定路由。",
    ),
    apache.PROFILE,
    nginx.PROFILE,
    iis.PROFILE,
    php_fpm.PROFILE,
    generic.PROFILE,
]

NOTES: list[ParserNote] = [
    *apache.NOTES,
    *nginx.NOTES,
    *iis.NOTES,
    *php_fpm.NOTES,
    *generic.NOTES,
]

PARSER_BY_ID = {profile.id: profile for profile in PROFILES}
NOTES_BY_ID = {note.id: note for note in NOTES}

# Parser-scope assumptions that restrict the quick-reference list.  The
# mapping is registry data, not widget logic.
SCOPE_ASSUMPTIONS: dict[str, set[str]] = {
    "apache_only": {"apache"},
    "nginx_only": {"nginx"},
    "iis_only": {"iis"},
    "php_fpm_strict": {"php_fpm", "php"},
}


def parser_options() -> list[tuple[str, str]]:
    return [(profile.label, profile.id) for profile in PROFILES]


def get_profile(parser_id: str) -> ParserProfile:
    return PARSER_BY_ID.get(parser_id, PARSER_BY_ID["generic"])


def notes_for(selected_assumptions: list[str], parser_id: str) -> list[ParserNote]:
    """Return cards relevant to the parser and selected hypotheses.

    With no parser-scope hypothesis all cards are shown (so the reference is
    discoverable).  With ``apache_only`` / ``iis_only`` / ... selected, only
    cards for those scopes remain; a union is used when several are selected.
    """
    selected = set(selected_assumptions)
    active_scopes: set[str] = set()
    for assumption_id, scopes in SCOPE_ASSUMPTIONS.items():
        if assumption_id in selected:
            active_scopes.update(scopes)
    if active_scopes:
        filtered = [note for note in NOTES if active_scopes & set(note.parser_scope)]
    else:
        filtered = list(NOTES)

    def score(note: ParserNote) -> tuple[int, int, int]:
        matches_parser = 1 if parser_id in note.parser_scope else 0
        matches_assumption = 1 if selected & set(note.related_assumptions) else 0
        original_order = NOTES.index(note)
        return (-matches_parser, -matches_assumption, original_order)

    return sorted(filtered, key=score)
