"""Context-sensitive completion candidate generation.

The engine is UI-independent and touch-free: it reads only the current text,
cursor offset, the selected Dialect, and the loaded preset repository.  The
GUI controller calls it from a background worker.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from .constants import CATEGORY_LABELS
from .dialects.adapter import foreign_prefix_suggestions
from .dialects.base import Dialect
from .text_utils import previous_line_break

_WORD_TOKEN = re.compile(r"([@A-Za-z_][A-Za-z0-9_@$]*)$")


@dataclass(frozen=True)
class CompletionCandidate:
    label: str
    insert: str
    kind: str  # keyword | function | snippet | conversion
    detail: str
    replace_start: int
    replace_end: int

    @property
    def kind_label(self) -> str:
        return {
            "keyword": "关键字",
            "function": "函数",
            "snippet": "片段",
            "conversion": "等价改写",
        }.get(self.kind, self.kind)


class CompletionEngine:
    """Build ranked candidates for the current token and dialect."""

    def __init__(self, max_results: int = 12) -> None:
        self.max_results = max_results

    def candidates(
        self,
        text: str,
        cursor_offset: int,
        dialect: Dialect,
        *,
        enabled: bool = True,
    ) -> list[CompletionCandidate]:
        if not enabled:
            return []
        cursor_offset = max(0, min(cursor_offset, len(text)))
        before = text[:cursor_offset]

        word_match = _WORD_TOKEN.search(before)
        token = word_match.group(1) if word_match else ""
        token_start = cursor_offset - len(token) if token else cursor_offset

        tail_start = previous_line_break(text, cursor_offset)
        raw_tail = before[tail_start:]
        leading = len(raw_tail) - len(raw_tail.lstrip())
        tail = raw_tail.lstrip()
        snippet_start = tail_start + leading

        candidates: list[CompletionCandidate] = []

        if token:
            folded = token.casefold()

            for keyword in dialect.keywords():
                if keyword.casefold() == folded:
                    # Nothing left to complete for an exact keyword; in
                    # particular this prevents the popup from immediately
                    # reopening after accepting SELECT.
                    continue
                if keyword.casefold().startswith(folded):
                    candidates.append(
                        CompletionCandidate(
                            label=keyword,
                            insert=keyword,
                            kind="keyword",
                            detail="SQL 关键字",
                            replace_start=token_start,
                            replace_end=cursor_offset,
                        )
                    )

            for preset in dialect.functions():
                matched_name = next(
                    (
                        name
                        for name in preset.match_names()
                        if name.casefold().startswith(folded)
                    ),
                    None,
                )
                if matched_name is None:
                    continue
                category = CATEGORY_LABELS.get(preset.category, preset.category)
                detail = f"{preset.signature} · {category}"
                if preset.description:
                    detail += f" · {preset.description}"
                candidates.append(
                    CompletionCandidate(
                        label=preset.name,
                        insert=preset.template,
                        kind="function",
                        detail=detail,
                        replace_start=token_start,
                        replace_end=cursor_offset,
                    )
                )

            for suggestion in foreign_prefix_suggestions(token, dialect):
                candidates.append(
                    CompletionCandidate(
                        label=suggestion.label,
                        insert=suggestion.insert,
                        kind="conversion",
                        detail=suggestion.detail,
                        replace_start=token_start,
                        replace_end=cursor_offset,
                    )
                )

        if tail:
            for group, fragments in dialect.injection_groups().items():
                for fragment in fragments:
                    if not fragment.casefold().startswith(tail.casefold()):
                        continue
                    candidates.append(
                        CompletionCandidate(
                            label=fragment,
                            insert=fragment,
                            kind="snippet",
                            detail=f"注入片段 · {group}",
                            replace_start=snippet_start,
                            replace_end=cursor_offset,
                        )
                    )

        if not candidates and not token and before.endswith("("):
            # The user just typed the opening parenthesis of a foreign
            # function (e.g. SLEEP().  Offer a full current-dialect rewrite
            # that replaces the name and the parenthesis.
            call = re.search(r"([@A-Za-z_][A-Za-z0-9_@$]*)\s*\($", before)
            if call:
                foreign_token = call.group(1)
                for suggestion in foreign_prefix_suggestions(foreign_token, dialect):
                    candidates.append(
                        CompletionCandidate(
                            label=suggestion.label,
                            insert=suggestion.insert,
                            kind="conversion",
                            detail=suggestion.detail,
                            replace_start=call.start(1),
                            replace_end=cursor_offset,
                        )
                    )

        if not candidates:
            return []

        token_folded = token.casefold()

        def rank(candidate: CompletionCandidate) -> tuple[int, int, int]:
            exact = (
                candidate.label.casefold() == token_folded
                or candidate.insert.casefold() == token_folded
            )
            kind_order = {"function": 0, "keyword": 1, "conversion": 2, "snippet": 3}
            # Exact matches first; then prefer functions/keywords over long
            # snippets; stable order within a rank is preserved by sort.
            return (0 if exact else 1, kind_order.get(candidate.kind, 9), len(candidate.label))

        candidates.sort(key=rank)

        deduped: list[CompletionCandidate] = []
        seen: set[tuple[str, str]] = set()
        for candidate in candidates:
            key = (candidate.label, candidate.insert)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(candidate)
            if len(deduped) >= self.max_results:
                break
        return deduped
