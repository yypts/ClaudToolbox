"""MySQL dialect metadata and syntax adapter."""

from __future__ import annotations

from .base import BaseDialect


class MySQLDialect(BaseDialect):
    name = "mysql"
    display_name = "MySQL"

    REFERENCE = {
        "line_comment": "-- (后跟空格) 或 #",
        "block_comment": "/* ... */",
        "string_concat": "CONCAT(a, b) 或 'a' 'b'",
        "version_query": "SELECT @@version",
        "time_delay": "SLEEP(5) / BENCHMARK(...)",
        "error_based": "EXTRACTVALUE / UPDATEXML",
        "identity": "USER() / DATABASE()",
    }

    SIGNATURES = {
        "version": (
            r"@@version\b",
            r"\bVERSION\s*\(\s*\)",
        ),
        "time_delay": (
            r"\bSLEEP\s*\(\s*\d+(?:\.\d+)?\s*\)",
            r"\bBENCHMARK\s*\([^()]*(?:\([^()]*\)[^()]*)*\)",
            r"\bSLEEP\s*\(",
        ),
        "error_based": (
            r"\bEXTRACTVALUE\s*\(\s*\d+\s*,\s*CONCAT\s*\(\s*0x7e\s*,\s*\(?(.+?)\)?\s*\)\s*\)",
            r"\bUPDATEXML\s*\(\s*\d+\s*,\s*CONCAT\s*\(\s*0x7e\s*,\s*\(?(.+?)\)?\s*\)\s*,\s*\d+\s*\)",
        ),
    }

    EXTRA_KEYWORDS = (
        "@@version",
        "SQL_CALC_FOUND_ROWS",
        "STRAIGHT_JOIN",
        "REGEXP",
        "RLIKE",
        "BINARY",
        "DUAL",
        "SEPARATOR",
    )

    def concat(self, a: str, b: str) -> str:
        return f"CONCAT({a}, {b})"

    def version_expr(self) -> str:
        return "@@version"

    def time_delay(self, seconds: int | float | str) -> str:
        return f"SLEEP({seconds})"

    def error_expr(self, payload: str) -> str:
        return f"EXTRACTVALUE(1, CONCAT(0x7e, ({payload})))"
