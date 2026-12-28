"""Preset loading and the process-wide preset repository.

Load order (later files win):

1. built-in files shipped in ``sqli_tui/presets/``
2. project files in ``<project>/presets/``
3. user files in ``~/.sqli-tui/``

Preset loaders are intentionally tolerant: a malformed custom file produces an
issue that the app can display, while all valid presets remain available.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .constants import DIALECT_ORDER
from .function_presets import (
    FunctionPreset,
    merge_function_presets,
    parse_function_file,
)
from .injection_presets import (
    InjectionBook,
    apply_injection_operations,
    empty_injection_book,
    parse_injection_operations,
)
from .metadata_presets import (
    MetadataQuery,
    empty_metadata_book,
    merge_metadata_queries,
    parse_metadata_file,
)
from .waf import WafProfile, merge_waf_profiles, parse_waf_file
from .yaml_loader import YamlError, load_yaml_file

BUILTIN_DIR = Path(__file__).resolve().parent / "presets"
USER_DIR_NAME = ".sqli-tui"

INJECTION_FILENAMES = ("injections.yaml", "presets.yaml")
RESERVED_FUNCTION_FILENAME = "functions.yaml"
WAF_FILENAMES = ("waf.yaml", "waf.yml")
METADATA_FILENAMES = ("metadata.yaml", "metadata.yml")


def _layer_injection_files(directory: Path) -> list[Path]:
    """Injection YAML files for one project/user layer, in load order.

    Besides the documented ``injections.yaml`` / ``presets.yaml`` names, any
    other ``*.yaml`` / ``*.yml`` file in a sqli-tui preset directory is treated
    as an injection preset.  ``functions.yaml`` is reserved for function
    presets, ``waf.yaml`` / ``waf.yml`` are reserved for WAF profiles, and
    ``metadata.yaml`` / ``metadata.yml`` are reserved for the server metadata
    query library.  ``presets.yaml`` is loaded last so it has the final say
    within the layer.
    """

    if not directory.is_dir():
        return []
    excludes = {
        *INJECTION_FILENAMES,
        RESERVED_FUNCTION_FILENAME,
        *WAF_FILENAMES,
        *METADATA_FILENAMES,
    }
    extras = sorted(
        (
            path
            for path in directory.iterdir()
            if path.is_file()
            and path.suffix.lower() in {".yaml", ".yml"}
            and path.name not in excludes
        ),
        key=lambda path: path.name.casefold(),
    )
    ordered: list[Path] = []
    for name in ("injections.yaml",):
        path = directory / name
        if path.is_file():
            ordered.append(path)
    ordered.extend(extras)
    presets_path = directory / "presets.yaml"
    if presets_path.is_file():
        ordered.append(presets_path)
    return ordered


def _layer_waf_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return [
        directory / name
        for name in WAF_FILENAMES
        if (directory / name).is_file()
    ]


def _layer_metadata_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return [
        directory / name
        for name in METADATA_FILENAMES
        if (directory / name).is_file()
    ]


@dataclass(frozen=True)
class PresetIssue:
    source: str
    message: str

    def __str__(self) -> str:
        return f"{self.source}: {self.message}"


@dataclass
class PresetStore:
    injections: InjectionBook = field(default_factory=empty_injection_book)
    functions: dict[str, list[FunctionPreset]] = field(
        default_factory=lambda: {dialect: [] for dialect in DIALECT_ORDER}
    )
    waf_profiles: list[WafProfile] = field(default_factory=list)
    metadata: dict[str, list[MetadataQuery]] = field(
        default_factory=empty_metadata_book
    )
    loaded_files: list[Path] = field(default_factory=list)
    issues: list[PresetIssue] = field(default_factory=list)
    project_dir: Path | None = None
    user_dir: Path | None = None
    builtin_dir: Path | None = None

    def functions_for(self, dialect: str) -> list[FunctionPreset]:
        """Return the current function list for a dialect (a shallow copy)."""

        return list(self.functions.get(dialect, []))

    def metadata_for(self, dialect: str) -> list[MetadataQuery]:
        """Return server metadata queries for a dialect."""

        return list(self.metadata.get(dialect, []))

    def injection_groups(self, dialect: str) -> dict[str, list[str]]:
        """Return injection groups for a dialect (a copy of the lists)."""

        return {
            group: list(fragments)
            for group, fragments in self.injections.get(dialect, {}).items()
        }

    def all_functions(self) -> Iterable[FunctionPreset]:
        for dialect in DIALECT_ORDER:
            yield from self.functions.get(dialect, [])

    def waf_profile(self, name: str) -> WafProfile | None:
        folded = name.strip().casefold()
        for profile in self.waf_profiles:
            if profile.name.casefold() == folded:
                return profile
        return None

    def function_index(self) -> dict[str, list[FunctionPreset]]:
        """Index functions across dialects by every name and alias."""

        index: dict[str, list[FunctionPreset]] = {}
        for dialect in DIALECT_ORDER:
            for preset in self.functions.get(dialect, []):
                for name in preset.match_names():
                    index.setdefault(name.casefold(), []).append(preset)
        return index


def _issue(store: PresetStore, source: Path | str, message: str) -> None:
    store.issues.append(PresetIssue(str(source), message))


def _load_function_file(store: PresetStore, path: Path, *, required: bool) -> None:
    if not path.is_file():
        if required:
            _issue(store, path, "built-in function preset file is missing")
        return
    try:
        raw = load_yaml_file(path)
    except YamlError as error:
        _issue(store, path, str(error))
        return
    presets, issues = parse_function_file(raw, source=str(path))
    for issue in issues:
        _issue(store, path, issue)
    merge_issues = merge_function_presets(
        store.functions, presets, source=str(path)
    )
    for issue in merge_issues:
        _issue(store, path, issue)
    store.loaded_files.append(path)


def _load_injection_file(store: PresetStore, path: Path, *, required: bool) -> None:
    if not path.is_file():
        if required:
            _issue(store, path, "built-in injection preset file is missing")
        return
    try:
        raw = load_yaml_file(path)
    except YamlError as error:
        _issue(store, path, str(error))
        return
    operations, issues = parse_injection_operations(raw, source=str(path))
    for issue in issues:
        _issue(store, path, issue)
    apply_injection_operations(store.injections, operations)
    store.loaded_files.append(path)


def _load_waf_file(store: PresetStore, path: Path, *, required: bool) -> None:
    if not path.is_file():
        if required:
            _issue(store, path, "built-in WAF preset file is missing")
        return
    try:
        raw = load_yaml_file(path)
    except YamlError as error:
        _issue(store, path, str(error))
        return
    profiles, issues = parse_waf_file(raw, source=str(path))
    for issue in issues:
        _issue(store, path, issue)
    merge_waf_profiles(store.waf_profiles, profiles)
    store.loaded_files.append(path)


def _load_metadata_file(store: PresetStore, path: Path, *, required: bool) -> None:
    if not path.is_file():
        if required:
            _issue(store, path, "built-in metadata query file is missing")
        return
    try:
        raw = load_yaml_file(path)
    except YamlError as error:
        _issue(store, path, str(error))
        return
    queries, issues = parse_metadata_file(raw, source=str(path))
    for issue in issues:
        _issue(store, path, issue)
    merge_metadata_queries(store.metadata, queries)
    store.loaded_files.append(path)


def load_preset_store(
    *,
    project_dir: Path | str | None = None,
    user_dir: Path | str | None = None,
    builtin_dir: Path | str | None = None,
) -> PresetStore:
    """Load built-in, project, and user presets in priority order."""

    project = Path(project_dir) if project_dir is not None else Path.cwd()
    user = Path(user_dir) if user_dir is not None else Path.home() / USER_DIR_NAME
    builtin = Path(builtin_dir) if builtin_dir is not None else BUILTIN_DIR

    store = PresetStore(
        project_dir=project,
        user_dir=user,
        builtin_dir=builtin,
    )

    # 1. Built-ins.
    _load_injection_file(store, builtin / "injections.yaml", required=True)
    _load_function_file(store, builtin / "functions.yaml", required=True)
    _load_waf_file(store, builtin / "waf.yaml", required=True)
    _load_metadata_file(store, builtin / "metadata.yaml", required=True)

    # 2. Project-level custom presets.
    project_presets = project / "presets"
    for path in _layer_injection_files(project_presets):
        _load_injection_file(store, path, required=False)
    _load_function_file(
        store, project_presets / RESERVED_FUNCTION_FILENAME, required=False
    )
    for path in _layer_waf_files(project_presets):
        _load_waf_file(store, path, required=False)
    for path in _layer_metadata_files(project_presets):
        _load_metadata_file(store, path, required=False)

    # 3. User-level custom presets (highest priority).
    for path in _layer_injection_files(user):
        _load_injection_file(store, path, required=False)
    _load_function_file(
        store, user / RESERVED_FUNCTION_FILENAME, required=False
    )
    for path in _layer_waf_files(user):
        _load_waf_file(store, path, required=False)
    for path in _layer_metadata_files(user):
        _load_metadata_file(store, path, required=False)

    return store


_STORE: PresetStore | None = None


def repository() -> PresetStore:
    """Return the process-wide preset store, lazily loading defaults."""

    global _STORE
    if _STORE is None:
        _STORE = load_preset_store()
    return _STORE


def load_repository(
    *,
    project_dir: Path | str | None = None,
    user_dir: Path | str | None = None,
    builtin_dir: Path | str | None = None,
) -> PresetStore:
    """Reload and install the process-wide preset store."""

    global _STORE
    _STORE = load_preset_store(
        project_dir=project_dir,
        user_dir=user_dir,
        builtin_dir=builtin_dir,
    )
    return _STORE


def set_repository(store: PresetStore) -> None:
    """Install an already constructed store (useful for tests)."""

    global _STORE
    _STORE = store
