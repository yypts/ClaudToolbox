"""Load built-in YAML rules and layer optional user overrides.

User rule files live in ``<rules_dir>/*.yaml`` (default
``~/.algotrace-tui/rules/``).  A user file with the same name as a built-in
rule is merged entry-by-entry: entries are matched by ``id`` (sources, tables),
``name`` (algorithms) or ``kind``/``id`` (compares), and a user entry replaces
the built-in entry with the same key.  New entries are appended.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .config import BUILTIN_RULES_DIR, BUILTIN_TEMPLATES_DIR

RULE_FILES = ("sources", "compares", "constants", "patterns", "algorithms")


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise ValueError(f"cannot parse rule file {path}: {exc}") from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"rule file {path} must contain a mapping")
    return loaded


def _entry_key(entry: Any) -> str:
    if not isinstance(entry, dict):
        return str(entry)
    for key in ("id", "name", "kind"):
        if key in entry:
            return str(entry[key])
    return json.dumps(entry, sort_keys=True, default=str)


def _merge_list(base: list, extra: list) -> list:
    merged: list = []
    index: dict[str, int] = {}
    for item in base:
        key = _entry_key(item)
        index[key] = len(merged)
        merged.append(item)
    for item in extra:
        key = _entry_key(item)
        if key in index:
            merged[index[key]] = item
        else:
            index[key] = len(merged)
            merged.append(item)
    return merged


def _merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in extra.items():
        if key in result and isinstance(result[key], list) and isinstance(value, list):
            result[key] = _merge_list(result[key], value)
        elif key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


@dataclass
class Rules:
    sources: dict[str, Any]
    compares: dict[str, Any]
    constants: dict[str, Any]
    patterns: dict[str, Any]
    algorithms: dict[str, Any]
    fingerprint: str
    files: dict[str, str]

    def source_rules(self) -> list[dict[str, Any]]:
        return list(self.sources.get("sources", []))

    def compare_rules(self) -> list[dict[str, Any]]:
        return list(self.compares.get("compares", []))

    def table_rules(self) -> list[dict[str, Any]]:
        return list(self.constants.get("tables", []))

    def algorithm_rules(self) -> list[dict[str, Any]]:
        return list(self.algorithms.get("algorithms", []))

    def pattern(self, *path: str, default: Any = None) -> Any:
        node: Any = self.patterns
        for key in path:
            if not isinstance(node, dict) or key not in node:
                return default
            node = node[key]
        return node

    def mnemonics(self, group: str) -> set[str]:
        values = self.patterns.get("mnemonics", {}).get(group, [])
        return {str(v).lower() for v in values}

    def algorithm_rule(self, name: str) -> dict[str, Any]:
        lowered = name.lower()
        for item in self.algorithms.get("algorithms", []):
            if lowered in {str(n).lower() for n in item.get("match_names", [item.get("name", "")])}:
                return item
        return {}


class RuleStore:
    """Resolves built-in and user rule files, with an immutable fingerprint."""

    def __init__(self, user_rules_dir: Path | str | None = None) -> None:
        self.user_rules_dir = Path(user_rules_dir).expanduser() if user_rules_dir else None
        self.files: dict[str, str] = {}
        raw: dict[str, dict[str, Any]] = {}
        for name in RULE_FILES:
            builtin = BUILTIN_RULES_DIR / f"{name}.yaml"
            base = _read_yaml(builtin) if builtin.is_file() else {}
            user_path = self.user_rules_dir / f"{name}.yaml" if self.user_rules_dir else None
            if user_path and user_path.is_file():
                raw[name] = _merge(base, _read_yaml(user_path))
                self.files[name] = str(user_path)
            else:
                raw[name] = base
                self.files[name] = str(builtin)
        # The constants rule file has a two-level layout (root `constants:`
        # plus sibling `families:` / `magic_constants:`).  Flatten it so the
        # rest of the program can consistently treat `rules.constants` as one
        # mapping containing tables, families and magic constants.
        const_root = raw["constants"]
        const_flat: dict[str, Any] = dict(const_root.get("constants", {}))
        const_flat["families"] = const_root.get("families", const_flat.get("families", []))
        const_flat["magic_constants"] = const_root.get("magic_constants", const_flat.get("magic_constants", {}))
        if "tables" in const_root:
            const_flat["tables"] = const_root["tables"]
        raw["constants"] = const_flat
        blob = json.dumps(raw, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
        self.fingerprint = hashlib.sha256(blob).hexdigest()
        self.rules = Rules(
            sources=raw["sources"],
            compares=raw["compares"],
            constants=raw["constants"],
            patterns=raw["patterns"],
            algorithms=raw["algorithms"],
            fingerprint=self.fingerprint,
            files=self.files,
        )
        self._load_algorithm_tables()

    def _load_algorithm_tables(self) -> None:
        # Imported lazily to avoid a circular import at module load.
        from ..algos.fingerprints import register_rules

        register_rules(self.rules)

    def template_dir(self, user_templates_dir: Path | str | None) -> Path:
        if user_templates_dir:
            candidate = Path(user_templates_dir).expanduser()
            if candidate.is_dir():
                return candidate
        return BUILTIN_TEMPLATES_DIR


def load_rules(user_rules_dir: Path | str | None = None) -> Rules:
    # register_rules is called by RuleStore construction.
    return RuleStore(user_rules_dir).rules
