"""Microsoft SQL Server dialect metadata and syntax adapter."""

from __future__ import annotations

from .base import BaseDialect


class MSSQLDialect(BaseDialect):
    name = "mssql"
    display_name = "MSSQL"

    REFERENCE = {
        "line_comment": "--",
        "block_comment": "/* ... */",
        "string_concat": "a + b",
        "version_query": "SELECT @@version",
        "time_delay": "WAITFOR DELAY '0:0:5'",
        "error_based": "CONVERT(int, ...)",
        "identity": "SUSER_NAME() / DB_NAME()",
    }

    # CAST/CONVERT are handled as ordinary conversion functions.  Whether
    # they are used for error-based extraction is application-dependent, so
    # automatic rewriting must not turn every CONVERT into an error payload.
    SIGNATURES = {
        "version": (r"@@version\b",),
        "time_delay": (
            r"\bWAITFOR\s+DELAY\s+'[^']*'",
            r"\bWAITFOR\s+DELAY\b",
        ),
    }

    EXTRA_KEYWORDS = (
        "@@version",
        "TOP",
        "WAITFOR",
        "DELAY",
        "IDENTITY",
        "NVARCHAR",
        "CROSS APPLY",
        "OUTER APPLY",
        "PIVOT",
        "UNPIVOT",
    )

    def concat(self, a: str, b: str) -> str:
        return f"({a} + {b})"

    def version_expr(self) -> str:
        return "@@version"

    def time_delay(self, seconds: int | float | str) -> str:
        seconds_text = str(seconds)
        if isinstance(seconds, float) and seconds.is_integer():
            seconds_text = str(int(seconds))
        return f"WAITFOR DELAY '0:0:{seconds_text}'"

    def error_expr(self, payload: str) -> str:
        return f"CONVERT(int, ({payload}))"
