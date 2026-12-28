"""Oracle Database dialect metadata and syntax adapter."""

from __future__ import annotations

from .base import BaseDialect


class OracleDialect(BaseDialect):
    name = "oracle"
    display_name = "Oracle"

    REFERENCE = {
        "line_comment": "--",
        "block_comment": "/* ... */",
        "string_concat": "a || b",
        "version_query": "SELECT banner FROM v$version",
        "time_delay": "DBMS_PIPE.RECEIVE_MESSAGE('a', 5)",
        "error_based": "CTXSYS.DRITHSX.SN(1, ...)",
        "identity": "USER / SYS_CONTEXT('USERENV', ...)",
    }

    SIGNATURES = {
        "version": (r"\bbanner\s+FROM\s+v\$version\b",),
        "time_delay": (
            r"\bDBMS_PIPE\.RECEIVE_MESSAGE\s*\(\s*'[^']*'\s*,\s*\d+(?:\.\d+)?\s*\)",
            r"\bDBMS_LOCK\.SLEEP\s*\(\s*\d+(?:\.\d+)?\s*\)",
            r"\bDBMS_PIPE\.RECEIVE_MESSAGE\s*\(",
        ),
        "error_based": (r"\bCTXSYS\.DRITHSX\.SN\s*\(\s*\d+\s*,\s*\((.+)\)\s*\)",),
    }

    EXTRA_KEYWORDS = (
        "ROWNUM",
        "DUAL",
        "CONNECT BY",
        "START WITH",
        "MINUS",
        "NVL2",
        "SYS_CONTEXT",
        "V$VERSION",
        "BANNER",
        "FETCH FIRST",
    )

    def concat(self, a: str, b: str) -> str:
        return f"({a} || {b})"

    def version_expr(self) -> str:
        return "banner FROM v$version"

    def time_delay(self, seconds: int | float | str) -> str:
        return f"DBMS_PIPE.RECEIVE_MESSAGE('a', {seconds})"

    def error_expr(self, payload: str) -> str:
        return f"CTXSYS.DRITHSX.SN(1, ({payload}))"
