"""Magic-method trigger hints and deserialization filter bypass notes."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from deser_tui.core.graph import FORMAT_ORDER

BUILTIN_MAGIC_DIR = Path(__file__).resolve().parent.parent / "magic"
BUILTIN_FILTER_FILE = Path(__file__).resolve().parent.parent / "filters" / "bypass_notes.yaml"
MAGIC_FILES = {
    "php": "php_magic.yaml",
    "java": "java_magic.yaml",
    "pickle": "pickle_magic.yaml",
    "ruby": "ruby_magic.yaml",
    "dotnet": "dotnet_magic.yaml",
    "yaml": "yaml_magic.yaml",
}


@dataclass
class KnowledgeBase:
    magic_dir: Path | str | None = None
    filter_file: Path | str | None = None
    magic: dict[str, dict[str, Any]] = field(default_factory=dict)
    filters: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.magic_dir = Path(self.magic_dir) if self.magic_dir is not None else BUILTIN_MAGIC_DIR
        self.filter_file = Path(self.filter_file) if self.filter_file is not None else BUILTIN_FILTER_FILE
        self.reload()

    def reload(self) -> None:
        self.magic = {}
        self.filters = {}
        self.errors = []
        for fmt in FORMAT_ORDER:
            path = self.magic_dir / MAGIC_FILES[fmt]
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except Exception as exc:
                self.errors.append(f"{path.name}: {exc}")
                data = {}
            self.magic[fmt] = data
        try:
            data = yaml.safe_load(self.filter_file.read_text(encoding="utf-8")) or {}
            self.filters = data.get("formats", {}) if isinstance(data, dict) else {}
        except Exception as exc:
            self.errors.append(f"{self.filter_file.name}: {exc}")
            self.filters = {}

    def magic_for(self, fmt: str, class_name: str = "") -> dict[str, Any]:
        data = self.magic.get(fmt, {})
        default = data.get("default", {}) if isinstance(data, dict) else {}
        classes = data.get("classes", {}) if isinstance(data, dict) else {}
        key = (class_name or "").strip().lstrip("\\")
        entry = None
        if key:
            if key in classes:
                entry = classes[key]
            elif key.replace("/", "\\") in classes:
                entry = classes[key.replace("/", "\\")]
            else:
                for name, candidate in classes.items():
                    if key.endswith("\\" + name) or key.endswith("." + name):
                        entry = candidate
                        break
        if entry:
            triggers = entry.get("triggers", default.get("triggers", []))
            note = entry.get("note", default.get("note", ""))
            return {"triggers": list(triggers), "note": str(note), "matched": True, "class_name": class_name}
        return {
            "triggers": list(default.get("triggers", [])),
            "note": str(default.get("note", "")),
            "matched": False,
            "class_name": class_name,
        }

    def filters_for(self, fmt: str) -> dict[str, Any]:
        data = self.filters.get(fmt, {})
        return data if isinstance(data, dict) else {}
