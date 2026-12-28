"""Configuration and path resolution for algotrace-tui."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
BUILTIN_RULES_DIR = PACKAGE_ROOT / "rules"
BUILTIN_TEMPLATES_DIR = PACKAGE_ROOT / "codegen" / "templates"
VERSION = "0.1.0"


def default_home() -> Path:
    value = os.environ.get("ALGOTRACE_TUI_HOME")
    return Path(value).expanduser() if value else Path.home() / ".algotrace-tui"


@dataclass
class AppConfig:
    home: Path
    cache_dir: Path
    rules_dir: Path
    templates_dir: Path
    config_path: Path
    use_cache: bool = True
    source: str = "defaults"

    @classmethod
    def load(cls, home: Path | str | None = None, config_path: Path | str | None = None) -> "AppConfig":
        home_path = Path(home).expanduser() if home else default_home()
        path = Path(config_path).expanduser() if config_path else home_path / "config.yaml"
        raw: dict[str, Any] = {}
        source = "defaults"
        if path.is_file():
            try:
                loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    raw = loaded
                    source = str(path)
            except Exception:
                # A malformed optional config must not stop analysis; fall
                # back to defaults and let the app log the problem.
                raw = {}
                source = f"{path} (unreadable, using defaults)"

        def resolve(key: str, default: Path) -> Path:
            value = raw.get(key)
            if value is None:
                return default
            p = Path(str(value)).expanduser()
            if not p.is_absolute():
                p = home_path / p
            return p

        cache_dir = resolve("cache_dir", home_path / "cache")
        rules_dir = resolve("rules_dir", home_path / "rules")
        templates_dir = resolve("templates_dir", home_path / "templates")
        use_cache = raw.get("use_cache", True)
        if isinstance(use_cache, str):
            use_cache = use_cache.strip().lower() not in {"0", "false", "no", "off"}
        return cls(
            home=home_path,
            cache_dir=cache_dir,
            rules_dir=rules_dir,
            templates_dir=templates_dir,
            config_path=path,
            use_cache=bool(use_cache),
            source=source,
        )

    def ensure_dirs(self) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.templates_dir.mkdir(parents=True, exist_ok=True)
