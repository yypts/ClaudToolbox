"""User configuration (~/.taint-tui/config.yaml)."""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

import yaml


def taint_home() -> Path:
    override = os.environ.get("TAINT_TUI_HOME")
    return Path(override).expanduser() if override else (Path.home() / ".taint-tui")


def default_config_path() -> Path:
    return taint_home() / "config.yaml"


@dataclass
class AppConfig:
    # Static propagation limits.
    max_propagation_depth: int = 64
    max_paths: int = 200
    max_rounds: int = 8
    max_functions: int = 400
    max_blocks_per_function: int = 1024
    max_instructions_per_function: int = 50000
    # angr enhancement is off unless the user explicitly opts in.
    angr_enabled: bool = False
    angr_timeout: float = 20.0
    angr_max_steps: int = 2000
    angr_max_states: int = 32
    angr_max_paths: int = 8
    # Paths (tilde-expanded on use).
    cache_dir: str = "~/.taint-tui/cache"
    rules_dir: str = "~/.taint-tui/rules"
    cache_enabled: bool = True
    # Reserved for user overrides.
    extra: dict[str, Any] | None = None

    def resolved_cache_dir(self) -> Path:
        p = Path(self.cache_dir).expanduser()
        if not p.is_absolute():
            p = taint_home() / p
        return p

    def resolved_rules_dir(self) -> Path:
        p = Path(self.rules_dir).expanduser()
        if not p.is_absolute():
            p = taint_home() / p
        return p

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save(self, path: Path | None = None) -> Path:
        target = path or default_config_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        data = {k: v for k, v in asdict(self).items() if k != "extra" or v}
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
        tmp.replace(target)
        return target


def _coerce(default_value: Any, value: Any) -> Any:
    if isinstance(default_value, bool):
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if isinstance(default_value, int) and not isinstance(default_value, bool):
        return int(value)
    if isinstance(default_value, float):
        return float(value)
    if isinstance(default_value, str):
        return str(value)
    return value


def load_config(path: str | Path | None = None) -> AppConfig:
    cfg = AppConfig()
    target = Path(path).expanduser() if path else default_config_path()
    if target.is_file():
        try:
            raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        except Exception:
            raw = {}
        if isinstance(raw, dict):
            known = {f.name for f in fields(AppConfig)}
            for key, value in raw.items():
                if key in known and key not in ("extra",):
                    try:
                        setattr(cfg, key, _coerce(getattr(cfg, key), value))
                    except (TypeError, ValueError):
                        pass
                elif key != "extra":
                    if cfg.extra is None:
                        cfg.extra = {}
                    cfg.extra[key] = value
    return cfg
