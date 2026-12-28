"""Placeholder parsing, navigation ordering and tiny search helpers."""
from __future__ import annotations

import re
from dataclasses import dataclass

PLACEHOLDER_RE = re.compile(r"\{([A-Z][A-Z0-9_]*)\}")
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class PlaceholderSpan:
    """One ``{NAME}`` occurrence and its character offsets in a string."""

    name: str
    start: int
    end: int

    @property
    def token(self) -> str:
        return "{" + self.name + "}"


def find_placeholder_spans(text: str) -> list[PlaceholderSpan]:
    return [
        PlaceholderSpan(m.group(1), m.start(), m.end())
        for m in PLACEHOLDER_RE.finditer(text)
    ]


def find_placeholder_names(text: str, limit: int | None = None) -> list[str]:
    """Return unique placeholder names in appearance order."""
    seen: set[str] = set()
    names: list[str] = []
    for span in find_placeholder_spans(text):
        if span.name not in seen:
            seen.add(span.name)
            names.append(span.name)
            if limit is not None and len(names) >= limit:
                break
    return names


def ordered_placeholder_spans(
    text: str, preferred: tuple[str, ...] | list[str] = ()
) -> list[PlaceholderSpan]:
    """Order spans for Tab navigation.

    Names listed in ``preferred`` are visited first, in that order (so a
    vector can declare, for example, SSH_DIR -> PUBKEY -> KEY even when the
    literal order of the skeleton is different).  All remaining spans follow
    in appearance order.  Duplicate occurrences of a preferred name are kept.
    """
    spans = find_placeholder_spans(text)
    order: list[PlaceholderSpan] = []
    used: set[int] = set()
    for name in preferred:
        for span in spans:
            if span.name == name and span.start not in used:
                order.append(span)
                used.add(span.start)
    for span in spans:
        if span.start not in used:
            order.append(span)
            used.add(span.start)
    return order


def priority_names(text: str, preferred: tuple[str, ...] | list[str] = ()) -> tuple[str, ...]:
    """A stable placeholder priority list for a piece of skeleton text."""
    found = ordered_placeholder_spans(text, preferred)
    names: list[str] = []
    for span in found:
        if span.name not in names:
            names.append(span.name)
    return tuple(names)


def strip_placeholders(text: str) -> str:
    """Remove ``{NAME}`` tokens, used for keyword-style assumption checks."""
    return PLACEHOLDER_RE.sub("", text)


def normalize_skeleton(text: str) -> str:
    return _WS_RE.sub(" ", text.strip().lower())


def one_line(text: str, limit: int = 68) -> str:
    value = _WS_RE.sub(" ", text.strip())
    if len(value) > limit:
        return value[: max(0, limit - 1)].rstrip() + "…"
    return value


def escape_rich(text: str) -> str:
    """Escape Rich markup without importing Rich in data modules.

    Only square brackets are meaningful to Rich markup; escaping them is
    enough for all text we render.  Newlines are preserved.
    """
    return text.replace("[", r"\[")


def fuzzy_match(query: str, *fields: str) -> bool:
    """Case-insensitive all-terms match with a subsequence fallback.

    The search box is a local filter over preset metadata; this helper never
    touches the network.  Terms separated by whitespace must all match either
    as substrings or as ordered character subsequences.
    """
    terms = [t for t in query.casefold().split() if t]
    if not terms:
        return True
    haystack = " ".join(fields).casefold()
    for term in terms:
        if term in haystack:
            continue
        # ordered subsequence fallback (e.g. "rds rd" matches redis-write)
        pos = 0
        for ch in term:
            pos = haystack.find(ch, pos)
            if pos < 0:
                return False
            pos += 1
    return True


def fuzzy_score(query: str, *fields: str) -> int:
    """Small deterministic relevance score used by search results."""
    q = query.casefold().strip()
    if not q:
        return 0
    primary = fields[0].casefold() if fields else ""
    haystack = " ".join(fields).casefold()
    score = 0
    if primary.startswith(q):
        score += 40
    elif q in primary:
        score += 25
    if q in haystack:
        score += 10
    for term in q.split():
        if term and term in haystack:
            score += 3
    return score


def dedupe(items):
    seen = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result
