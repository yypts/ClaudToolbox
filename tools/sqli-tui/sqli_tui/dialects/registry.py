"""Dialect registry and lookup helpers."""

from __future__ import annotations

from ..constants import DIALECT_ORDER, resolve_dialect_name
from .base import Dialect
from .mysql import MySQLDialect
from .mssql import MSSQLDialect
from .oracle import OracleDialect
from .postgresql import PostgreSQLDialect
from .sqlite import SQLiteDialect

_DIALECTS: dict[str, Dialect] = {
    "mysql": MySQLDialect(),
    "mssql": MSSQLDialect(),
    "postgresql": PostgreSQLDialect(),
    "oracle": OracleDialect(),
    "sqlite": SQLiteDialect(),
}


def get_dialect(name: str) -> Dialect:
    """Return the singleton dialect for a canonical name or alias."""

    dialect_id = resolve_dialect_name(name)
    if dialect_id is None:
        raise ValueError(f"unknown database dialect: {name!r}")
    return _DIALECTS[dialect_id]


def all_dialects() -> list[Dialect]:
    return [_DIALECTS[key] for key in DIALECT_ORDER]


def canonical_name(name: str) -> str:
    dialect_id = resolve_dialect_name(name)
    if dialect_id is None:
        raise ValueError(f"unknown database dialect: {name!r}")
    return dialect_id
