"""PostgreSQL dialect metadata and syntax adapter."""

from __future__ import annotations

from .base import BaseDialect


class PostgreSQLDialect(BaseDialect):
    name = "postgresql"
    display_name = "PostgreSQL"

    REFERENCE = {
        "line_comment": "--",
        "block_comment": "/* ... */",
        "string_concat": "a || b",
        "version_query": "SELECT version()",
        "time_delay": "pg_sleep(5)",
        "error_based": "CAST(... AS int)",
        "identity": "CURRENT_USER / current_database()",
    }

    # CAST is an ordinary conversion function; its use as an error-based
    # primitive is captured in the reference table, not auto-rewritten.
    SIGNATURES = {
        "version": (r"\bversion\s*\(\s*\)",),
        "time_delay": (
            r"\bpg_sleep\s*\(\s*\d+(?:\.\d+)?\s*\)",
            r"\bpg_sleep\s*\(",
        ),
    }

    EXTRA_KEYWORDS = (
        "ILIKE",
        "RETURNING",
        "ON CONFLICT",
        "DO NOTHING",
        "SERIAL",
        "JSONB",
        "LATERAL",
        "NULLS LAST",
        "DISTINCT ON",
    )

    def concat(self, a: str, b: str) -> str:
        return f"({a} || {b})"

    def version_expr(self) -> str:
        return "version()"

    def time_delay(self, seconds: int | float | str) -> str:
        return f"pg_sleep({seconds})"

    def error_expr(self, payload: str) -> str:
        return f"CAST(({payload}) AS int)"
