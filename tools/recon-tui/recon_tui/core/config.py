"""配置与规则文件加载。

内置规则位于包内 rules/；用户目录 ~/.recon-tui/rules/ 中同名文件优先。
配置位于 ~/.recon-tui/config.yaml（可用 RECON_TUI_HOME 覆盖根目录）。
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .model import RateConfig


def package_root() -> Path:
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        candidate = base / "recon_tui"
        if candidate.exists():
            return candidate
        return base
    return Path(__file__).resolve().parent.parent


def builtin_rules_dir() -> Path:
    return package_root() / "rules"


def recon_home() -> Path:
    return Path(os.environ.get("RECON_TUI_HOME", str(Path.home() / ".recon-tui"))).expanduser()


def default_config_path() -> Path:
    return recon_home() / "config.yaml"


def default_session_dir() -> Path:
    return recon_home() / "sessions"


def user_rules_dir() -> Path:
    return recon_home() / "rules"


@dataclass
class AppConfig:
    rate: RateConfig = field(default_factory=RateConfig)
    rules_dir: Path = field(default_factory=user_rules_dir)
    session_dir: Path = field(default_factory=default_session_dir)
    wordlist: Path | None = None
    # 只在内置降级目录模式中追加到内置字典之后；dirsearch 仍使用 wordlist。
    extra_wordlist: Path | None = None
    subdomain_wordlist: Path | None = None
    tool_paths: dict[str, str] = field(default_factory=dict)
    tool_timeouts: dict[str, int] = field(default_factory=dict)
    dns_nameservers: list[str] = field(default_factory=list)
    dns_port: int = 53
    config_path: Path | None = None

    def __post_init__(self) -> None:
        self.rate = self.rate.validate()

    # ------------------------------------------------------------- rule lookup
    def rule_file(self, name: str) -> Path:
        user = self.rules_dir / name
        if user.is_file():
            return user
        builtin = builtin_rules_dir() / name
        if builtin.is_file():
            return builtin
        # 兼容用户将 rules_dir 指向包内规则目录的情况。
        alt = Path(__file__).resolve().parent.parent / "rules" / name
        return alt if alt.is_file() else builtin

    def wordlist_path(self, name: str, override: str | Path | None = None) -> Path:
        if override:
            p = Path(str(override)).expanduser()
            if p.is_file():
                return p
        user = self.rules_dir / name
        if user.is_file():
            return user
        return builtin_rules_dir() / name

    def load_yaml_rule(self, name: str, default: Any = None) -> Any:
        path = self.rule_file(name)
        try:
            with path.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            return data if data is not None else default
        except (OSError, yaml.YAMLError):
            return default


def _expand_path(value: Any) -> Path | None:
    if not value:
        return None
    return Path(str(value)).expanduser()


def load_config(path: str | Path | None = None) -> AppConfig:
    cfg_path = Path(path).expanduser() if path else default_config_path()
    data: dict[str, Any] = {}
    if cfg_path.is_file():
        try:
            with cfg_path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, yaml.YAMLError):
            data = {}

    rate = RateConfig.from_dict(data.get("rate") if isinstance(data.get("rate"), dict) else None)
    default_wl = package_root() / "rules" / "dirsearch_wordlist.txt"
    default_sub_wl = package_root() / "rules" / "subdomains_top5000.txt"
    rules_dir = _expand_path(data.get("rules_dir")) or user_rules_dir()
    session_dir = _expand_path(data.get("session_dir") or data.get("sessions_dir")) or default_session_dir()
    wordlist = _expand_path(data.get("wordlist")) or default_wl
    extra_wordlist = _expand_path(data.get("extra_wordlist"))
    sub_wl = _expand_path(data.get("subdomain_wordlist")) or default_sub_wl
    tool_paths = data.get("tool_paths") if isinstance(data.get("tool_paths"), dict) else {}
    tool_timeouts = data.get("tool_timeouts") if isinstance(data.get("tool_timeouts"), dict) else {}
    dns_cfg = data.get("dns") if isinstance(data.get("dns"), dict) else {}
    nameservers = dns_cfg.get("nameservers") or []
    if isinstance(nameservers, str):
        nameservers = [n.strip() for n in nameservers.split(",") if n.strip()]
    try:
        port = int(dns_cfg.get("port", 53) or 53)
    except (TypeError, ValueError):
        port = 53
    return AppConfig(
        rate=rate,
        rules_dir=Path(rules_dir).expanduser(),
        session_dir=Path(session_dir).expanduser(),
        wordlist=wordlist,
        extra_wordlist=extra_wordlist,
        subdomain_wordlist=sub_wl,
        tool_paths={str(k): str(v) for k, v in tool_paths.items()},
        tool_timeouts={str(k): int(v) for k, v in tool_timeouts.items()},
        dns_nameservers=[str(n) for n in nameservers if str(n).strip()],
        dns_port=port,
        config_path=cfg_path,
    )


def load_wordlist(name: str, custom_path: str | Path | None = None) -> list[str]:
    """读取字典并去重，过滤注释、空行和控制字符串。"""
    cfg = load_config()
    path = cfg.wordlist_path(name, custom_path)
    return load_wordlist_path(path)


def load_wordlist_path(path: Path) -> list[str]:
    entries: list[str] = []
    seen: set[str] = set()
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if any(ord(ch) < 32 for ch in line) or "{{" in line or "}}" in line:
                    continue
                if line not in seen:
                    seen.add(line)
                    entries.append(line)
    except OSError:
        return []
    return entries
