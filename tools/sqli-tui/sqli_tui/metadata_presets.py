"""Server metadata query library.

This module stores *queries* for discovering server/database metadata --
database names, schemas, tables, column names/types/comments, keys, identity,
and version.  It never connects to a server.  Queries may contain ``{table}``
placeholders; the GUI selects the first placeholder after insertion and Tab
moves to the next one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .constants import DIALECT_ORDER, resolve_dialect_name
from .placeholders import PLACEHOLDER_RE

METADATA_CATEGORY_ORDER: tuple[str, ...] = (
    "database",
    "schema",
    "table",
    "column",
    "identity",
    "version",
)

METADATA_CATEGORY_LABELS: dict[str, str] = {
    "database": "数据库清单",
    "schema": "库 / Schema",
    "table": "表清单",
    "column": "列 / 字段",
    "identity": "身份 / 权限",
    "version": "版本",
}


class MetadataDataError(ValueError):
    """A metadata query entry is invalid."""


def _text(raw: Mapping[str, Any], key: str, source: str, *, required: bool = True) -> str:
    value = raw.get(key, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise MetadataDataError(f"{source}: field {key!r} must be a string")
    if required and not value.strip():
        raise MetadataDataError(f"{source}: missing required non-empty field {key!r}")
    return value.strip()


@dataclass(frozen=True)
class MetadataQuery:
    name: str
    dialect: str
    category: str
    title: str
    purpose: str
    query: str
    notes: str = ""

    def placeholder_names(self) -> tuple[str, ...]:
        names: list[str] = []
        for match in PLACEHOLDER_RE.finditer(self.query):
            name = match.group(1)
            if name not in names:
                names.append(name)
        return tuple(names)

    def has_placeholders(self) -> bool:
        return bool(PLACEHOLDER_RE.search(self.query))

    def is_search_match(self, text: str) -> bool:
        needle = text.strip().casefold()
        if not needle:
            return True
        haystack = " ".join(
            [
                self.name,
                self.dialect,
                self.category,
                METADATA_CATEGORY_LABELS.get(self.category, self.category),
                self.title,
                self.purpose,
                self.query,
                self.notes,
            ]
        ).casefold()
        return needle in haystack

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        source: str = "<metadata>",
        default_dialect: str | None = None,
    ) -> "MetadataQuery":
        if not isinstance(raw, Mapping):
            raise MetadataDataError(f"{source}: metadata entry must be a mapping")

        name = _text(raw, "name", source)
        dialect_raw = raw.get("dialect", default_dialect)
        if dialect_raw is None:
            raise MetadataDataError(f"{source}: entry {name!r} has no dialect")
        dialect = resolve_dialect_name(str(dialect_raw))
        if dialect is None:
            raise MetadataDataError(
                f"{source}: entry {name!r} uses unknown dialect {dialect_raw!r}; "
                f"expected one of {', '.join(DIALECT_ORDER)}"
            )
        category = _text(raw, "category", source).lower()
        title = _text(raw, "title", source)
        purpose = _text(raw, "purpose", source)
        query = _text(raw, "query", source)
        notes = _text(raw, "notes", source, required=False)

        return cls(
            name=name,
            dialect=dialect,
            category=category,
            title=title,
            purpose=purpose,
            query=query,
            notes=notes,
        )


def parse_metadata_file(
    raw: Any,
    *,
    source: str = "<metadata>",
) -> tuple[list[MetadataQuery], list[str]]:
    """Validate a metadata YAML/JSON document.

    Canonical format is a list of entries.  A mapping with a ``metadata`` key,
    or ``{dialect: [entries]}``, is accepted for convenience.
    """

    issues: list[str] = []
    queries: list[MetadataQuery] = []
    if raw is None:
        return queries, issues

    if isinstance(raw, Mapping) and "metadata" in raw:
        raw = raw["metadata"]

    entries: list[tuple[Any, str | None, str]] = []
    if isinstance(raw, list):
        for index, item in enumerate(raw, start=1):
            entries.append((item, None, f"{source} #{index}"))
    elif isinstance(raw, Mapping):
        for dialect_key, items in raw.items():
            dialect = resolve_dialect_name(str(dialect_key))
            if dialect is None:
                issues.append(
                    f"{source}: unknown dialect {dialect_key!r} (skipped)"
                )
                continue
            if not isinstance(items, list):
                issues.append(
                    f"{source}: dialect {dialect_key!r} must map to a list (skipped)"
                )
                continue
            for index, item in enumerate(items, start=1):
                entries.append(
                    (item, dialect, f"{source} {dialect_key} #{index}")
                )
    else:
        return queries, [
            f"{source}: top-level value must be a list or mapping"
        ]

    for item, default_dialect, item_source in entries:
        try:
            queries.append(
                MetadataQuery.from_mapping(
                    item,
                    source=item_source,
                    default_dialect=default_dialect,
                )
            )
        except MetadataDataError as error:
            issues.append(str(error))
    return queries, issues


def empty_metadata_book() -> dict[str, list[MetadataQuery]]:
    return {dialect: [] for dialect in DIALECT_ORDER}


def merge_metadata_queries(
    target: dict[str, list[MetadataQuery]],
    incoming: Iterable[MetadataQuery],
) -> None:
    """Replace same-dialect/same-name entries in place; otherwise append."""

    for query in incoming:
        bucket = target.setdefault(query.dialect, [])
        for index, existing in enumerate(bucket):
            if existing.name.casefold() == query.name.casefold():
                bucket[index] = query
                break
        else:
            bucket.append(query)
