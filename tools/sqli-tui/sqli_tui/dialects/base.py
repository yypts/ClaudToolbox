"""Common Dialect interface.

A Dialect is a small data-driven adapter: metadata and SQL syntax live in the
concrete dialect modules, while function presets come from the preset
repository.  UI code talks only to this interface.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Mapping

from ..constants import DIALECT_DISPLAY, DIALECT_ORDER
from ..function_presets import FunctionPreset


@dataclass(frozen=True)
class ReferenceDimension:
    key: str
    label: str


REFERENCE_DIMENSIONS: tuple[ReferenceDimension, ...] = (
    ReferenceDimension("line_comment", "行注释"),
    ReferenceDimension("block_comment", "块注释"),
    ReferenceDimension("string_concat", "字符串连接"),
    ReferenceDimension("version_query", "版本查询"),
    ReferenceDimension("time_delay", "延时函数"),
    ReferenceDimension("error_based", "报错注入"),
    ReferenceDimension("identity", "用户/库信息"),
)

BASE_KEYWORDS: tuple[str, ...] = (
    "SELECT",
    "FROM",
    "WHERE",
    "UNION",
    "ALL",
    "AND",
    "OR",
    "ORDER BY",
    "GROUP BY",
    "HAVING",
    "LIMIT",
    "OFFSET",
    "INSERT",
    "UPDATE",
    "DELETE",
    "INTO",
    "VALUES",
    "SET",
    "NULL",
    "IS",
    "NOT",
    "LIKE",
    "IN",
    "EXISTS",
    "BETWEEN",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "DISTINCT",
    "AS",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "ON",
    "ASC",
    "DESC",
    "TRUE",
    "FALSE",
    "COUNT",
    "DATABASE",
    "TABLE",
    "COLUMNS",
    "INFORMATION_SCHEMA",
    "SCHEMA",
)


class Dialect(ABC):
    """Interface implemented by every database dialect."""

    name: str
    display_name: str
    REFERENCE: Mapping[str, str] = {}
    SIGNATURES: Mapping[str, tuple[str, ...]] = {}
    EXTRA_KEYWORDS: tuple[str, ...] = ()

    # -- metadata ---------------------------------------------------------
    def comment_style(self) -> str:
        return self.REFERENCE["line_comment"]

    def block_comment_style(self) -> str:
        return self.REFERENCE["block_comment"]

    def reference_items(self) -> list[tuple[str, str]]:
        """Return ``(label, text)`` rows in the canonical dimension order."""

        return [(dim.label, self.REFERENCE[dim.key]) for dim in REFERENCE_DIMENSIONS]

    def reference_value(self, key: str) -> str:
        return self.REFERENCE[key]

    # -- SQL snippets / expressions --------------------------------------
    @abstractmethod
    def concat(self, a: str, b: str) -> str:
        """Return the dialect-specific string concatenation expression."""

    @abstractmethod
    def version_expr(self) -> str:
        """Return an expression that yields the database version banner."""

    @abstractmethod
    def time_delay(self, seconds: int | float | str) -> str:
        """Return a dialect-specific delay expression/statement."""

    @abstractmethod
    def error_expr(self, payload: str) -> str:
        """Wrap a payload in a dialect-specific error-based expression."""

    # -- keyword and function candidates ---------------------------------
    def keywords(self) -> list[str]:
        seen: set[str] = set()
        result: list[str] = []
        for keyword in (*BASE_KEYWORDS, *self.EXTRA_KEYWORDS):
            folded = keyword.casefold()
            if folded not in seen:
                seen.add(folded)
                result.append(keyword)
        return result

    def functions(self) -> list[FunctionPreset]:
        from ..preset_store import repository

        return repository().functions_for(self.name)

    def injection_groups(self) -> dict[str, list[str]]:
        """Return one-click snippets for this dialect.

        Injection presets live in a separate file from function presets, but
        the UI still accesses them through the Dialect interface.
        """

        from ..preset_store import repository

        return repository().injection_groups(self.name)

    def metadata_queries(self) -> list:
        """Return server metadata queries for this dialect.

        Entries are ``MetadataQuery`` objects from the preset repository.
        """

        from ..preset_store import repository

        return repository().metadata_for(self.name)

    def equivalent_function(self, name: str) -> str | None:
        """Find an equivalent function in this dialect.

        If this dialect already supports ``name`` (by canonical name or
        alias), the canonical name is returned.  Otherwise every dialect's
        function presets are searched for an ``equivalent`` entry targeting
        this dialect.
        """

        from ..preset_store import repository

        folded = name.strip().casefold()
        if not folded:
            return None

        for preset in self.functions():
            names = {item.casefold() for item in preset.match_names()}
            if folded in names:
                return preset.name

        for dialect_name in DIALECT_ORDER:
            if dialect_name == self.name:
                continue
            for preset in repository().functions_for(dialect_name):
                names = {item.casefold() for item in preset.match_names()}
                if folded in names:
                    target = preset.equivalent.get(self.name)
                    if target:
                        return target
        return None

    # -- foreign syntax signatures ---------------------------------------
    def syntax_patterns(self, feature: str | None = None) -> tuple[str, ...]:
        if feature is None:
            return tuple(
                pattern for patterns in self.SIGNATURES.values() for pattern in patterns
            )
        return tuple(self.SIGNATURES.get(feature, ()))

    def signature_features(self) -> tuple[str, ...]:
        return tuple(self.SIGNATURES.keys())

    def __str__(self) -> str:
        return self.display_name


class BaseDialect(Dialect):
    """Concrete default labels shared by the built-in dialects."""

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if "name" in cls.__dict__:
            display = cls.__dict__.get("display_name")
            if display is None:
                cls.display_name = DIALECT_DISPLAY[cls.name]
