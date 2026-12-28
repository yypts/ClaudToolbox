"""Preset overlay loading and YAML-backed services.

Load order (later wins on id collision, entries are appended otherwise):

1. built-in Python plugins (services/, vectors/, echoes/, poststage/, templates,
   strategies, assumptions)
2. built-in package ``presets/`` directory
3. project ``<project>/presets/`` directory (default: current working dir)
4. user ``~/.postexp-tui/`` directory

Supported overlay files: ``services.yaml``, ``vectors.yaml``, ``echoes.yaml``,
``poststage.yaml``, ``templates.yaml``, ``strategies.yaml`` and (optional)
``assumptions.yaml``.  Files may also contain JSON, which is parsed as YAML.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from .builtins import build_builtin_registry
from .constants import STAGE_CATEGORIES, STAGES
from .models import (
    CompatHint,
    EchoSkeleton,
    FilterAssumption,
    PostStageSkeleton,
    ServiceProfile,
    StrategyPreset,
    TemplatePreset,
    VectorPreset,
    VersionNote,
)
from .placeholders import find_placeholder_names
from .registry import Registry
from .services.base import ListedService
from .yaml_lite import YamlLiteError, loads

OVERLAY_FILES = (
    "services.yaml",
    "vectors.yaml",
    "echoes.yaml",
    "poststage.yaml",
    "templates.yaml",
    "strategies.yaml",
    "assumptions.yaml",
)


# ---------------------------------------------------------------------------
# YAML-backed service
# ---------------------------------------------------------------------------
def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().casefold() in ("1", "true", "yes", "on")
    return bool(value)


def _version_rows(service_id: str, raw: Any) -> list[VersionNote]:
    rows: list[VersionNote] = []
    for item in _as_list(raw):
        if isinstance(item, str):
            rows.append(VersionNote(service_id, item, "", (), ""))
            continue
        if not isinstance(item, dict):
            continue
        rows.append(
            VersionNote(
                str(item.get("service_scope") or item.get("service") or service_id),
                str(item.get("feature") or item.get("name") or "未命名特性"),
                str(item.get("version_range") or item.get("versions") or ""),
                tuple(str(x) for x in _as_list(item.get("prerequisites"))),
                str(item.get("risk_note") or item.get("risk") or ""),
            )
        )
    return rows


def _compat_rows(raw: Any) -> list[CompatHint]:
    rows: list[CompatHint] = []
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        pattern = str(item.get("pattern") or "")
        replacement = str(item.get("replacement") or "")
        if not pattern or not replacement:
            continue
        rows.append(
            CompatHint(
                pattern,
                str(item.get("label") or "外部语法"),
                replacement,
                str(item.get("note") or ""),
            )
        )
    return rows


class YamlServiceProfile(ListedService):
    """ServiceProfile implementation populated from ``services.yaml``."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.id = str(data.get("id") or "").strip()
        self.name = str(data.get("name") or self.id)
        try:
            self.default_port = int(data.get("default_port") or 0)
        except (TypeError, ValueError):
            self.default_port = 0
        self.auth_modes = [str(x) for x in _as_list(data.get("auth_modes"))] or ["未说明"]
        self.summary = str(data.get("summary") or "")
        self.probe_list = [str(x) for x in _as_list(data.get("probe_skeletons", data.get("probe_list")))]
        self.exec_list = [str(x) for x in _as_list(data.get("command_exec_vectors", data.get("exec_list")))]
        self.write_list = [str(x) for x in _as_list(data.get("write_file_vectors", data.get("write_list")))]
        self.persistence_list = [str(x) for x in _as_list(data.get("persistence_vectors", data.get("persistence_list")))]
        self.version_text = str(data.get("version_notes") or data.get("version_text") or "")
        self.prerequisites_list = [str(x) for x in _as_list(data.get("prerequisites"))]
        self.limitations_text = str(data.get("limitations") or data.get("limitations_text") or "")
        self.sandbox_text = str(data.get("sandbox_notes") or data.get("sandbox_text") or "")
        self.keyword_list = [str(x) for x in _as_list(data.get("keyword_blacklist", data.get("keyword_list")))]
        self.version_rows = _version_rows(
            self.id, data.get("version_matrix", data.get("version_rows"))
        )
        self.compat_rows = _compat_rows(data.get("syntax_hints", data.get("compat_rows")))


# ---------------------------------------------------------------------------
# Preset construction / overlay
# ---------------------------------------------------------------------------
_TUPLE_FIELDS = {"prerequisites", "conflicts", "applicable_when", "tags", "placeholder_names"}


def _field_names(cls) -> set[str]:
    return {field.name for field in dataclasses.fields(cls)}


def _normalise_preset_dict(data: dict[str, Any], existing: Any | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {}
    known = _field_names(type(existing)) if existing is not None else None
    if existing is not None:
        # Start with existing values so partial overrides are possible.
        for field in dataclasses.fields(existing):
            if field.name == "kind":
                continue
            result[field.name] = getattr(existing, field.name)

    if "service" in data and "service_scope" not in data:
        data = {**data, "service_scope": data["service"]}
    for key, value in data.items():
        if key == "service" or key == "kind":
            continue
        if existing is not None and known is not None and key not in known:
            continue
        if key in _TUPLE_FIELDS:
            if isinstance(value, str):
                if key == "placeholder_names" and not value.strip():
                    result[key] = ()
                else:
                    result[key] = (value,)
            else:
                result[key] = tuple(str(item) for item in _as_list(value))
        elif key in ("requires_egress", "requires_dns", "requires_callback", "note_only", "include_in_layer", "strip_placeholders", "caveat_only"):
            result[key] = _as_bool(value)
        elif key == "priority":
            try:
                result[key] = float(value)
            except (TypeError, ValueError):
                result[key] = 0.0
        elif key == "min_length":
            try:
                result[key] = int(value)
            except (TypeError, ValueError):
                result[key] = 0
        elif value is None:
            result[key] = ""
        else:
            result[key] = value
    return result


def _build_preset(data: dict[str, Any], registry: Registry, path_label: str):
    kind = str(data.get("kind") or "").strip().lower()
    preset_id = str(data.get("id") or "").strip()
    if not preset_id:
        raise YamlLiteError(f"{path_label}: preset entry is missing 'id'")
    tables = {
        "vector": registry.vectors,
        "template": registry.templates,
        "echo": registry.echoes,
        "poststage": registry.poststage,
    }
    classes = {
        "vector": VectorPreset,
        "template": TemplatePreset,
        "echo": EchoSkeleton,
        "poststage": PostStageSkeleton,
    }
    if kind not in tables:
        raise YamlLiteError(f"{path_label}: preset {preset_id!r} has unknown kind {kind!r}")
    existing = tables[kind].get(preset_id)
    normalised = _normalise_preset_dict(data, existing)
    normalised["id"] = preset_id

    # derive/validate required fields
    normalised.setdefault("name", preset_id)
    normalised["name"] = str(normalised.get("name") or preset_id)
    default_stage = {"echo": "echo", "poststage": "persistence"}.get(kind, "command")
    if existing is not None:
        stage = str(normalised.get("stage") or existing.stage)
    else:
        stage = str(normalised.get("stage") or default_stage)
    if stage not in STAGES:
        raise YamlLiteError(f"{path_label}: preset {preset_id!r} has unknown stage {stage!r}")
    normalised["stage"] = stage
    normalised.setdefault("service_scope", existing.service_scope if existing is not None else "generic")
    normalised["service_scope"] = str(normalised.get("service_scope") or "generic")
    normalised.setdefault("category", existing.category if existing is not None else STAGE_CATEGORIES.get(stage, stage))
    normalised["category"] = str(normalised.get("category") or STAGE_CATEGORIES.get(stage, stage))
    normalised.setdefault("skeleton", existing.skeleton if existing is not None else "")
    if normalised["skeleton"] is None:
        normalised["skeleton"] = ""
    normalised["skeleton"] = str(normalised["skeleton"]).rstrip("\n")
    normalised.setdefault("description", existing.description if existing is not None else "")
    normalised["description"] = str(normalised.get("description") or "")
    normalised.setdefault("injection_use", existing.injection_use if existing is not None else "")
    normalised["injection_use"] = str(normalised.get("injection_use") or "")
    normalised.setdefault("version_notes", existing.version_notes if existing is not None else "")
    normalised["version_notes"] = str(normalised.get("version_notes") or "")
    normalised.setdefault("risk_note", existing.risk_note if existing is not None else "")
    normalised["risk_note"] = str(normalised.get("risk_note") or "")

    # placeholders: recompute for new entries, and when a skeleton override
    # arrives without an explicit placeholder_names field.
    if "placeholder_names" not in data or not normalised.get("placeholder_names"):
        if existing is None or "skeleton" in data:
            normalised["placeholder_names"] = tuple(
                find_placeholder_names(normalised["skeleton"], limit=None)
            )
        elif existing is not None:
            normalised["placeholder_names"] = tuple(existing.placeholder_names)

    for field in ("prerequisites", "conflicts", "applicable_when", "tags"):
        normalised[field] = tuple(normalised.get(field) or ())

    if "note_only" not in data:
        if existing is not None:
            normalised["note_only"] = existing.note_only
        else:
            normalised["note_only"] = not bool(normalised["skeleton"].strip())
    else:
        normalised["note_only"] = _as_bool(normalised.get("note_only"))

    if "priority" in normalised:
        try:
            normalised["priority"] = float(normalised["priority"])
        except (TypeError, ValueError):
            normalised["priority"] = 0.0

    if kind == "echo":
        normalised.setdefault("mode", existing.mode if existing is not None else "direct")
        normalised.setdefault("include_in_layer", existing.include_in_layer if existing is not None else True)
        normalised["include_in_layer"] = _as_bool(normalised.get("include_in_layer"), True)
    else:
        normalised.pop("mode", None)
        normalised.pop("include_in_layer", None)

    cls = classes[kind]
    allowed = _field_names(cls) - {"kind"}
    kwargs = {key: value for key, value in normalised.items() if key in allowed}
    # dataclass field defaults cover anything not explicitly supplied.
    return cls(**kwargs)


def _load_yaml_file(path: Path) -> Any:
    return loads(path.read_text(encoding="utf-8"))


def _entries(document: Any, key: str) -> list:
    if document is None:
        return []
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        value = document.get(key)
        if value is None:
            # also accept a single-entry mapping or common aliases
            for alias in (key.rstrip("s"), "items", "presets"):
                if alias in document:
                    value = document.get(alias)
                    break
        if value is None:
            return []
        return value if isinstance(value, list) else [value]
    return []


def apply_overlay_dir(registry: Registry, directory: Path) -> None:
    """Apply all supported YAML files from one directory to ``registry``."""
    directory = Path(directory)
    if not directory.is_dir():
        return
    warnings = registry.load_warnings

    # 1) services.yaml
    path = directory / "services.yaml"
    if path.is_file():
        try:
            doc = _load_yaml_file(path)
            for item in _entries(doc, "services"):
                if not isinstance(item, dict) or not item.get("id"):
                    warnings.append(f"{path}: skipped service entry without id")
                    continue
                profile = YamlServiceProfile(item)
                registry.register_service(profile)
        except (YamlLiteError, OSError, ValueError) as exc:
            warnings.append(f"{path}: {exc}")

    # 2) vectors / echoes / poststage / templates
    for filename, key, attr, kind in (
        ("vectors.yaml", "vectors", "vectors", "vector"),
        ("echoes.yaml", "echoes", "echoes", "echo"),
        ("poststage.yaml", "poststage", "poststage", "poststage"),
        ("templates.yaml", "templates", "templates", "template"),
    ):
        path = directory / filename
        if not path.is_file():
            continue
        try:
            doc = _load_yaml_file(path)
        except (YamlLiteError, OSError, ValueError) as exc:
            warnings.append(f"{path}: {exc}")
            continue
        for index, item in enumerate(_entries(doc, key), start=1):
            if not isinstance(item, dict):
                warnings.append(f"{path}: entry #{index} is not a mapping, skipped")
                continue
            try:
                preset = _build_preset({**item, "kind": kind}, registry, f"{path} entry #{index}")
            except (YamlLiteError, TypeError, ValueError) as exc:
                warnings.append(f"{path}: {exc}")
                continue
            if kind == "vector":
                if preset.service_scope not in registry.services:
                    warnings.append(
                        f"{path}: vector {preset.id!r} references unknown service {preset.service_scope!r}; "
                        "define it in services.yaml first (entry skipped)"
                    )
                    continue
                registry.add_vector(preset)
            elif kind == "echo":
                registry.add_echo(preset)
            elif kind == "poststage":
                registry.add_poststage(preset)
            else:
                registry.add_template(preset)

    # 3) strategies.yaml (references are validated against the loaded registry)
    path = directory / "strategies.yaml"
    if path.is_file():
        try:
            doc = _load_yaml_file(path)
            for index, item in enumerate(_entries(doc, "strategies"), start=1):
                if not isinstance(item, dict) or not item.get("id"):
                    warnings.append(f"{path}: strategy entry #{index} without id, skipped")
                    continue
                steps = tuple(str(step) for step in _as_list(item.get("steps")))
                if not steps:
                    warnings.append(f"{path}: strategy {item.get('id')!r} has no steps, skipped")
                    continue
                unknown = [step for step in steps if registry.resolve(step) is None]
                if unknown:
                    warnings.append(
                        f"{path}: strategy {item.get('id')!r} references unknown presets {unknown}, skipped"
                    )
                    continue
                try:
                    strategy = StrategyPreset(
                        id=str(item["id"]),
                        name=str(item.get("name") or item["id"]),
                        description=str(item.get("description") or ""),
                        service_scope=str(item.get("service_scope") or item.get("service") or "generic"),
                        steps=steps,
                        stage=str(item.get("stage") or ""),
                        echo_mode=str(item.get("echo_mode") or ""),
                        note=str(item.get("note") or ""),
                    )
                except (TypeError, ValueError) as exc:
                    warnings.append(f"{path}: strategy entry #{index}: {exc}")
                    continue
                registry.add_strategy(strategy)
        except (YamlLiteError, OSError, ValueError) as exc:
            warnings.append(f"{path}: {exc}")

    # 4) optional assumptions overlay
    path = directory / "assumptions.yaml"
    if path.is_file():
        try:
            doc = _load_yaml_file(path)
            for index, item in enumerate(_entries(doc, "assumptions"), start=1):
                if not isinstance(item, dict) or not item.get("id"):
                    warnings.append(f"{path}: assumption entry #{index} without id, skipped")
                    continue
                try:
                    assumption = FilterAssumption(
                        id=str(item["id"]),
                        name=str(item.get("name") or item["id"]),
                        category=str(item.get("category") or "自定义假设"),
                        description=str(item.get("description") or ""),
                        tokens=tuple(str(x) for x in _as_list(item.get("tokens"))),
                        regex=str(item.get("regex") or ""),
                        flag=str(item.get("flag") or ""),
                        min_length=int(item.get("min_length") or 0),
                        scope=str(item.get("scope") or ""),
                        strip_placeholders=_as_bool(item.get("strip_placeholders")),
                        caveat_only=_as_bool(item.get("caveat_only")),
                        conflict_note=str(item.get("conflict_note") or ""),
                    )
                except (TypeError, ValueError) as exc:
                    warnings.append(f"{path}: assumption entry #{index}: {exc}")
                    continue
                registry.add_assumption(assumption)
        except (YamlLiteError, OSError, ValueError) as exc:
            warnings.append(f"{path}: {exc}")

    registry.rebuild_indexes()


def _project_presets_dir(project_dir: str | Path | None) -> Path:
    if project_dir is None:
        return Path.cwd() / "presets"
    path = Path(project_dir).expanduser()
    if (path / "presets").is_dir():
        return path / "presets"
    # Be forgiving when the caller passes the presets directory itself.
    if any((path / name).is_file() for name in OVERLAY_FILES):
        return path
    return path / "presets"


def load_registry(
    project_dir: str | Path | None = None,
    user_dir: str | Path | None = None,
    *,
    use_project: bool = True,
    use_user: bool = True,
    use_package_presets: bool = True,
) -> Registry:
    """Build the built-in registry and apply overlay layers in priority order.

    User entries with the same id replace earlier ones; new ids are appended.
    Invalid overlay entries are skipped and recorded in
    :attr:`Registry.load_warnings` (the GUI still starts).
    """
    registry = build_builtin_registry()
    layers: list[Path] = []
    if use_package_presets:
        layers.append(Path(__file__).resolve().parent / "presets")
    if use_project:
        layers.append(_project_presets_dir(project_dir))
    if use_user:
        layers.append(Path(user_dir).expanduser() if user_dir is not None else Path.home() / ".postexp-tui")
    for layer in layers:
        apply_overlay_dir(registry, layer)
    registry.rebuild_indexes()
    return registry


__all__ = [
    "YamlServiceProfile",
    "apply_overlay_dir",
    "load_registry",
    "OVERLAY_FILES",
]
