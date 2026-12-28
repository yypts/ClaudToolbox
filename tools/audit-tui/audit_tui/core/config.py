"""User configuration under ~/.audit-tui/config.yaml (or --config)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

AUDIT_HOME = Path.home() / ".audit-tui"
DEFAULT_IGNORE_DIRS = [
    "node_modules",
    "vendor",
    ".git",
    "dist",
    "build",
    "__pycache__",
    "bower_components",
    ".venv",
    "venv",
    "site-packages",
    "target",
    "out",
    "bin",
    "obj",
]
DEFAULT_IGNORE_GLOBS = ["*.min.js", "*.map"]
DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024


@dataclass
class Config:
    ignore_dirs: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_DIRS))
    ignore_globs: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_GLOBS))
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    parse_mode: str = "auto"
    confidence_threshold: str = "low"
    rule_paths: list[str] = field(default_factory=list)
    cache_dir: str = str(AUDIT_HOME / "cache")
    source_path: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def audit_home(self) -> Path:
        return AUDIT_HOME

    @property
    def user_rules_dir(self) -> Path:
        return AUDIT_HOME / "rules"

    @classmethod
    def load(cls, explicit_path: str | Path | None = None) -> "Config":
        path = Path(explicit_path).expanduser() if explicit_path else AUDIT_HOME / "config.yaml"
        config = cls(source_path=str(path) if path.exists() else "")
        if not path.exists():
            return config
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            config.errors.append(f"配置读取失败: {exc}")
            return config
        if not isinstance(data, dict):
            config.errors.append("配置文件顶层必须是映射")
            return config
        config._apply(data)
        return config

    def _apply(self, data: dict[str, Any]) -> None:
        def string_list(key: str) -> list[str] | None:
            value = data.get(key)
            if value is None:
                return None
            if not isinstance(value, (list, tuple)):
                self.errors.append(f"{key} 应为列表")
                return None
            return [str(item) for item in value if str(item).strip()]

        dirs = string_list("ignore_dirs") or string_list("ignored_dirs")
        if dirs is not None:
            self.ignore_dirs = dirs
        globs = string_list("ignore_globs")
        if globs is not None:
            self.ignore_globs = globs
        size = data.get("max_file_size_bytes", data.get("max_file_size"))
        if size is not None:
            try:
                value = int(size)
                if value >= 1024 and value <= 512 * 1024 * 1024:
                    self.max_file_size = value
                else:
                    self.errors.append("max_file_size_bytes 超出合理范围")
            except (TypeError, ValueError):
                self.errors.append("max_file_size_bytes 必须是整数")
        mode = data.get("parse_mode")
        if mode is not None:
            if str(mode) in {"auto", "treesitter", "fallback"}:
                self.parse_mode = str(mode)
            else:
                self.errors.append("parse_mode 必须是 auto/treesitter/fallback")
        threshold = data.get("confidence_threshold")
        if threshold is not None:
            if str(threshold) in {"low", "medium", "high"}:
                self.confidence_threshold = str(threshold)
            else:
                self.errors.append("confidence_threshold 必须是 low/medium/high")
        paths = string_list("rule_paths")
        if paths is not None:
            self.rule_paths = paths
        cache = data.get("cache_dir")
        if cache:
            candidate = Path(str(cache)).expanduser().resolve()
            allowed_root = (AUDIT_HOME / "cache").expanduser().resolve()
            if candidate == allowed_root or allowed_root in candidate.parents:
                self.cache_dir = str(candidate)
            else:
                self.errors.append(
                    "cache_dir 必须位于默认缓存根 ~/.audit-tui/cache/ 下"
                )
