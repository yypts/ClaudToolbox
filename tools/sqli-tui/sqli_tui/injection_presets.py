"""Injection snippet presets.

Built-in and custom files share this shape::

    mysql:
      "UNION 探测":
        - "' UNION SELECT NULL-- -"

For a full replacement of a built-in group, use the extended form::

    mysql:
      "UNION 探测":
        replace: true
        fragments:
          - "' UNION SELECT 1-- -"

The first form appends to an existing group.  All data stays as plain strings;
no target, credential, host, or network information belongs in these files.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .constants import DIALECT_ORDER, resolve_dialect_name

InjectionBook = dict[str, dict[str, list[str]]]


@dataclass(frozen=True)
class InjectionOperation:
    """A validated group operation, preserving replace/remove semantics."""

    dialect: str
    group: str
    fragments: tuple[str, ...] = ()
    replace: bool = False
    remove: bool = False


def empty_injection_book() -> InjectionBook:
    return {dialect: {} for dialect in DIALECT_ORDER}


def parse_injection_operations(
    raw: Any,
    *,
    source: str = "<preset>",
) -> tuple[list[InjectionOperation], list[str]]:
    """Validate an injection document into ordered group operations."""

    issues: list[str] = []
    operations: list[InjectionOperation] = []
    if raw is None:
        return operations, issues

    if isinstance(raw, Mapping) and "injections" in raw:
        raw = raw["injections"]
    if not isinstance(raw, Mapping):
        return operations, [
            f"{source}: top-level value must map dialect names to groups"
        ]

    for dialect_key, groups in raw.items():
        dialect = resolve_dialect_name(str(dialect_key))
        if dialect is None:
            issues.append(f"{source}: unknown dialect {dialect_key!r} (skipped)")
            continue
        parsed, group_issues = _parse_groups(groups, dialect, source)
        issues.extend(group_issues)
        for group_name, spec in parsed.items():
            fragments = spec["fragments"]
            replace = spec["replace"]
            remove = spec["remove"]
            if not isinstance(fragments, list):
                issues.append(
                    f"{source}: {dialect}/{group_name} must be a list of fragments (skipped)"
                )
                continue
            validated: list[str] = []
            for index, fragment in enumerate(fragments, start=1):
                if not isinstance(fragment, str) or not fragment.strip():
                    issues.append(
                        f"{source}: {dialect}/{group_name} fragment #{index} "
                        f"is not a non-empty string (skipped)"
                    )
                    continue
                validated.append(fragment)
            operations.append(
                InjectionOperation(
                    dialect=dialect,
                    group=group_name,
                    fragments=tuple(validated),
                    replace=replace,
                    remove=remove,
                )
            )
    return operations, issues


def _parse_groups(
    groups: Any,
    dialect: str,
    source: str,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    if not isinstance(groups, Mapping):
        return {}, [f"{source}: dialect {dialect!r} must map to groups"]
    parsed: dict[str, dict[str, Any]] = {}
    issues: list[str] = []
    for group, value in groups.items():
        group_name = str(group).strip()
        if not group_name:
            issues.append(f"{source}: {dialect} has an empty group name (skipped)")
            continue
        if isinstance(value, Mapping):
            fragments = value.get("fragments", value.get("items", []))
            parsed[group_name] = {
                "fragments": fragments,
                "replace": bool(value.get("replace", False)),
                "remove": bool(value.get("remove", False)),
            }
        elif isinstance(value, list):
            parsed[group_name] = {
                "fragments": value,
                "replace": False,
                "remove": False,
            }
        else:
            issues.append(
                f"{source}: {dialect}/{group_name} must be a list of strings (skipped)"
            )
    return parsed, issues


def apply_injection_operations(
    target: InjectionBook,
    operations: list[InjectionOperation],
) -> None:
    """Apply validated group operations to a book in place."""

    for operation in operations:
        groups = target.setdefault(operation.dialect, {})
        if operation.remove:
            groups.pop(operation.group, None)
            continue
        if operation.replace or operation.group not in groups:
            groups[operation.group] = list(operation.fragments)
        else:
            groups[operation.group] = _dedupe(
                [*groups[operation.group], *operation.fragments]
            )


def parse_injection_file(
    raw: Any,
    *,
    source: str = "<preset>",
) -> tuple[InjectionBook, list[str]]:
    """Validate an injection document into a standalone book.

    For layered loading use :func:`parse_injection_operations` and
    :func:`apply_injection_operations` so replace/remove operations retain
    their meaning against earlier layers.
    """

    operations, issues = parse_injection_operations(raw, source=source)
    book = empty_injection_book()
    apply_injection_operations(book, operations)
    return book, issues


def merge_injection_book(
    target: InjectionBook,
    incoming: Mapping[str, Any],
    *,
    source: str = "<preset>",
) -> list[str]:
    """Merge a raw or normalized injection mapping into ``target``.

    This helper is kept for callers that want to merge an already parsed
    mapping.  The loader itself uses operation-level parsing to preserve
    replace/remove across layers.
    """

    # If the incoming mapping is a raw document, parse it with full semantics
    # first.  A normalized book has list values and goes through the legacy
    # append path below.
    looks_raw = bool(incoming) and all(
        isinstance(value, Mapping) for value in incoming.values()
    )
    if looks_raw:
        operations, issues = parse_injection_operations(incoming, source=source)
        apply_injection_operations(target, operations)
        return issues

    issues: list[str] = []
    for dialect_key, groups in incoming.items():
        dialect = resolve_dialect_name(str(dialect_key))
        if dialect is None:
            issues.append(f"{source}: unknown dialect {dialect_key!r} (skipped)")
            continue
        if not isinstance(groups, Mapping):
            issues.append(f"{source}: dialect {dialect!r} must map to groups (skipped)")
            continue
        target_groups = target.setdefault(dialect, {})
        for group, value in groups.items():
            group_name = str(group).strip()
            if not isinstance(value, list):
                continue
            validated = [
                fragment
                for fragment in value
                if isinstance(fragment, str) and fragment.strip()
            ]
            if group_name not in target_groups:
                target_groups[group_name] = _dedupe(validated)
            else:
                target_groups[group_name] = _dedupe(
                    [*target_groups[group_name], *validated]
                )
    return issues


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result
