"""Shared constants and small normalization helpers."""

from __future__ import annotations

DIALECT_ORDER: tuple[str, ...] = ("mysql", "mssql", "postgresql", "oracle", "sqlite")

DIALECT_DISPLAY: dict[str, str] = {
    "mysql": "MySQL",
    "mssql": "MSSQL",
    "postgresql": "PostgreSQL",
    "oracle": "Oracle",
    "sqlite": "SQLite",
}

DIALECT_ALIASES: dict[str, str] = {
    "mysql": "mysql",
    "mariadb": "mysql",
    "mssql": "mssql",
    "sqlserver": "mssql",
    "sql-server": "mssql",
    "sql_server": "mssql",
    "postgresql": "postgresql",
    "postgres": "postgresql",
    "pgsql": "postgresql",
    "pg": "postgresql",
    "oracle": "oracle",
    "ora": "oracle",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
}

CATEGORY_ORDER: tuple[str, ...] = (
    "string",
    "aggregate",
    "datetime",
    "convert",
    "conditional",
    "system",
    "delay",
    "error",
    "hash",
    "regex",
    "json",
)

CATEGORY_LABELS: dict[str, str] = {
    "string": "字符串处理",
    "aggregate": "聚合连接",
    "datetime": "时间",
    "convert": "类型转换",
    "conditional": "条件与空值",
    "system": "系统信息",
    "delay": "延时",
    "error": "报错注入",
    "hash": "哈希/编码",
    "regex": "正则",
    "json": "JSON/XML",
}

# Additional names are shown after the canonical categories are sorted.
CATEGORY_DISPLAY_ORDER: tuple[str, ...] = CATEGORY_ORDER


def resolve_dialect_name(value: str) -> str | None:
    """Resolve a user supplied dialect name/alias to its canonical id."""

    return DIALECT_ALIASES.get(str(value).strip().lower())
