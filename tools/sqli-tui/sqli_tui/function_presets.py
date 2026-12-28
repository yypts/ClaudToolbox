"""Function preset data model and loading helpers.

The UI never hard-codes function names or SQL syntax.  Every function shown in
the sidebar, the completion popup, or used for a cross-dialect hint comes from
``FunctionPreset`` records loaded from YAML files.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .constants import DIALECT_ORDER, resolve_dialect_name
from .placeholders import PlaceholderSpan, find_placeholders


class PresetDataError(ValueError):
    """A preset record is missing required fields or has invalid types."""


@dataclass(frozen=True)
class FunctionPreset:
    # Field order mirrors the published schema.  The last three fields are
    # optional for hand-written custom presets; built-ins fill all of them.
    name: str
    category: str
    signature: str
    template: str
    aliases: list[str]
    dialect: str
    description: str = ""
    injection_use: str = ""
    equivalent: dict[str, str] = field(default_factory=dict)

    def placeholder_spans(self) -> list[PlaceholderSpan]:
        return find_placeholders(self.template)

    def match_names(self) -> tuple[str, ...]:
        """Names that may be typed to complete this function."""

        seen: set[str] = set()
        names: list[str] = []
        for value in [self.name, *self.aliases]:
            folded = value.casefold()
            if folded not in seen:
                seen.add(folded)
                names.append(value)
        return tuple(names)

    def is_search_match(self, query: str) -> bool:
        needle = query.strip().casefold()
        if not needle:
            return True
        haystack = " ".join(
            [
                self.name,
                self.category,
                self.signature,
                self.description,
                self.injection_use,
                " ".join(self.aliases),
            ]
        ).casefold()
        return needle in haystack

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        source: str = "<preset>",
        default_dialect: str | None = None,
    ) -> "FunctionPreset":
        if not isinstance(raw, Mapping):
            raise PresetDataError(f"{source}: function entry must be a mapping")

        name = _required_text(raw, "name", source)
        category = _required_text(raw, "category", source).lower()
        signature = _required_text(raw, "signature", source)
        template = _required_text(raw, "template", source, preserve_space=True)
        dialect_raw = raw.get("dialect", default_dialect)
        if dialect_raw is None:
            raise PresetDataError(f"{source}: function {name!r} has no dialect")
        dialect = resolve_dialect_name(str(dialect_raw))
        if dialect is None:
            raise PresetDataError(
                f"{source}: function {name!r} uses unknown dialect {dialect_raw!r}; "
                f"expected one of {', '.join(DIALECT_ORDER)}"
            )

        aliases = raw.get("aliases", [])
        if aliases is None:
            aliases = []
        if isinstance(aliases, str):
            aliases = [aliases]
        if not isinstance(aliases, list) or not all(isinstance(item, str) for item in aliases):
            raise PresetDataError(f"{source}: {name}.aliases must be a list of strings")

        equivalent_raw = raw.get("equivalent", {})
        if equivalent_raw is None:
            equivalent_raw = {}
        if not isinstance(equivalent_raw, Mapping):
            raise PresetDataError(f"{source}: {name}.equivalent must be a mapping")
        equivalent: dict[str, str] = {}
        for other, target in equivalent_raw.items():
            other_name = resolve_dialect_name(str(other))
            if other_name is None:
                raise PresetDataError(
                    f"{source}: {name}.equivalent has unknown dialect {other!r}"
                )
            if not isinstance(target, str) or not target.strip():
                raise PresetDataError(
                    f"{source}: {name}.equivalent[{other_name}] must be a non-empty string"
                )
            equivalent[other_name] = target.strip()

        return cls(
            name=name,
            category=category,
            signature=signature,
            template=template,
            dialect=dialect,
            description=_optional_text(raw, "description", source, name),
            injection_use=_optional_text(raw, "injection_use", source, name),
            aliases=[item.strip() for item in aliases if item.strip()],
            equivalent=equivalent,
        )


def _required_text(
    raw: Mapping[str, Any],
    key: str,
    source: str,
    *,
    preserve_space: bool = False,
) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise PresetDataError(f"{source}: missing required string field {key!r}")
    return value if preserve_space else value.strip()


def _optional_text(raw: Mapping[str, Any], key: str, source: str, name: str) -> str:
    value = raw.get(key, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise PresetDataError(f"{source}: {name}.{key} must be a string")
    return value.strip()


def parse_function_file(
    raw: Any,
    *,
    source: str = "<preset>",
) -> tuple[list[FunctionPreset], list[str]]:
    """Validate one function preset file.

    The canonical format is a list of ``FunctionPreset`` mappings.  For
    convenience a top-level mapping with a ``functions`` key is accepted too,
    as is ``{dialect: [entries]}``.
    """

    entries: list[tuple[Mapping[str, Any], str | None, str]] = []
    default_dialect: str | None = None

    if raw is None:
        return [], []
    if isinstance(raw, list):
        for index, item in enumerate(raw, start=1):
            if isinstance(item, Mapping):
                entries.append((item, None, f"{source} #{index}"))
            else:
                entries.append(({}, None, f"{source} #{index}"))
    elif isinstance(raw, Mapping):
        maybe_functions = raw.get("functions")
        top_dialect = raw.get("dialect")
        if top_dialect is not None:
            default_dialect = resolve_dialect_name(str(top_dialect))
            if default_dialect is None:
                return [], [f"{source}: unknown top-level dialect {top_dialect!r}"]
        if maybe_functions is not None:
            for index, item in enumerate(maybe_functions, start=1):
                if isinstance(item, Mapping):
                    entries.append((item, default_dialect, f"{source} #{index}"))
                else:
                    entries.append(({}, default_dialect, f"{source} #{index}"))
        else:
            # {dialect: [FunctionPreset, ...]}
            for dialect_key, items in raw.items():
                if dialect_key in {"dialect", "functions"}:
                    continue
                dialect = resolve_dialect_name(str(dialect_key))
                if dialect is None:
                    entries.append(({}, None, f"{source}: dialect {dialect_key!r}"))
                    continue
                if not isinstance(items, list):
                    entries.append(
                        ({}, dialect, f"{source}: dialect {dialect_key!r} must map to a list")
                    )
                    continue
                for index, item in enumerate(items, start=1):
                    if isinstance(item, Mapping):
                        entries.append((item, dialect, f"{source} {dialect_key} #{index}"))
                    else:
                        entries.append(({}, dialect, f"{source} {dialect_key} #{index}"))
    else:
        return [], [f"{source}: top-level value must be a list or mapping"]

    presets: list[FunctionPreset] = []
    issues: list[str] = []
    for item, default, item_source in entries:
        if not item:
            issues.append(f"{item_source}: entry must be a mapping")
            continue
        try:
            presets.append(
                FunctionPreset.from_mapping(item, source=item_source, default_dialect=default)
            )
        except PresetDataError as error:
            issues.append(str(error))
    return presets, issues


def merge_function_presets(
    target: dict[str, list[FunctionPreset]],
    incoming: Iterable[FunctionPreset],
    *,
    source: str = "<preset>",
) -> list[str]:
    """Merge functions, replacing same-dialect/same-name entries in place."""

    issues: list[str] = []
    for preset in incoming:
        if preset.dialect not in DIALECT_ORDER:
            issues.append(f"{source}: unknown dialect {preset.dialect!r}")
            continue
        bucket = target.setdefault(preset.dialect, [])
        for index, existing in enumerate(bucket):
            if existing.name.casefold() == preset.name.casefold():
                bucket[index] = preset
                break
        else:
            bucket.append(preset)
    return issues
