"""SQLite dialect metadata and syntax adapter.

SQLite has no ``SLEEP`` and no dedicated error-based primitive.  The adapter
uses heavy ``randomblob`` queries for time-based delays and JSON path errors as
a best-effort error trigger.
"""

from __future__ import annotations

from .base import BaseDialect


class SQLiteDialect(BaseDialect):
    name = "sqlite"
    display_name = "SQLite"

    REFERENCE = {
        "line_comment": "--",
        "block_comment": "/* ... */",
        "string_concat": "a || b",
        "version_query": "SELECT sqlite_version()",
        "time_delay": "randomblob(N) 重负载查询（无内置 SLEEP）",
        "error_based": "JSON_EXTRACT 非法路径（版本相关，非稳定回显）",
        "identity": "sqlite_version() / sqlite_source_id()（无 USER()）",
    }

    SIGNATURES = {
        "version": (
            r"\bsqlite_version\s*\(\s*\)",
            r"\bsqlite_source_id\s*\(\s*\)",
        ),
        # Only large randomblob calls are treated as delay attempts.  Normal
        # uses such as randomblob(16) must not trigger a cross-dialect warning.
        "time_delay": (r"\brandomblob\s*\(\s*\d{6,}\s*\)",),
    }

    EXTRA_KEYWORDS = (
        "SQLITE_VERSION",
        "SQLITE_SOURCE_ID",
        "ROWID",
        "GLOB",
        "AUTOINCREMENT",
        "PRAGMA",
        "VACUUM",
        "ATTACH",
        "DETACH",
        "WITH RECURSIVE",
        "ON CONFLICT",
        "UPSERT",
        "WITHOUT ROWID",
        "STRICT",
        "RANDOMBLOB",
    )

    def concat(self, a: str, b: str) -> str:
        return f"({a} || {b})"

    def version_expr(self) -> str:
        return "sqlite_version()"

    def time_delay(self, seconds: int | float | str) -> str:
        try:
            value = float(seconds)
        except (TypeError, ValueError):
            value = 5.0
        # 50,000,000 blob bytes is the calibration point for 5 seconds.  This
        # is a heavy query, not a real sleep primitive, so the wall time is
        # only a rough starting point for the tester.
        size = max(1, int(round(value * 10_000_000)))
        return f"randomblob({size})"

    def error_expr(self, payload: str) -> str:
        return f"JSON_EXTRACT(({payload}), '$[')"
