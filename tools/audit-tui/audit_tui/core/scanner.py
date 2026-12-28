"""Read-only project directory scanning with ignore rules and size limits."""
from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from ..parser.lang_detect import detect_language, detect_project_frameworks
from .config import Config
from .model import SourceFile

SUPPORTED_HINT = "支持 JS/TS/JSX/TSX、Python、PHP、Java、Go、Ruby、C#、C/C++"


@dataclass
class ScanResult:
    root: Path
    files: dict[str, SourceFile] = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration: float = 0.0


def project_hash(root: str | Path) -> str:
    real = str(Path(root).expanduser().resolve())
    return hashlib.sha256(real.encode("utf-8", "ignore")).hexdigest()[:24]


def _scan_file(
    path: Path, relative: str, language: str, config: Config
) -> SourceFile:
    size = path.stat().st_size
    digest = hashlib.sha256()
    lines = 0
    has_nul = False
    last_byte = b""
    # Stream so a misconfigured large file cannot exhaust memory while hashing.
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            lines += chunk.count(b"\n")
            last_byte = chunk[-1:]
            if not has_nul and b"\x00" in chunk[:65536]:
                has_nul = True
    if size and last_byte != b"\n":
        lines += 1
    if not size:
        lines = 0

    reason = ""
    if has_nul:
        reason = "二进制内容（检测到 NUL 字节）"
    elif size > config.max_file_size:
        reason = f"超过文件大小上限 {config.max_file_size} 字节"
    for pattern in config.ignore_globs:
        if fnmatch(relative, pattern) or fnmatch(path.name, pattern):
            reason = reason or f"默认忽略模式 {pattern}"
            break
    parse_mode = "" if reason else ""
    return SourceFile(
        path=relative,
        language=language,
        size=size,
        lines=lines,
        sha256=digest.hexdigest(),
        parse_mode=parse_mode,
        parse_errors=[],
        is_ignored=bool(reason),
        ignore_reason=reason,
    )


def _ends_with_newline(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            handle.seek(-1, os.SEEK_END)
            return handle.read(1) == b"\n"
    except OSError:
        return False


def scan_project(root: str | Path, config: Config | None = None) -> ScanResult:
    """Scan a project without modifying anything and without following symlinks."""

    config = config or Config()
    started = time.perf_counter()
    root_path = Path(root).expanduser().resolve()
    result = ScanResult(root=root_path)
    if not root_path.exists():
        result.errors.append(f"路径不存在: {root_path}")
        result.duration = time.perf_counter() - started
        return result
    if not root_path.is_dir():
        result.errors.append(f"不是目录: {root_path}")
        result.duration = time.perf_counter() - started
        return result

    ignored_dirs = set(config.ignore_dirs)
    files: dict[str, SourceFile] = {}
    try:
        for current, dirnames, filenames in os.walk(root_path, followlinks=False):
            current_path = Path(current)
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in ignored_dirs
                and not (current_path / name).is_symlink()
            )
            for filename in sorted(filenames):
                file_path = current_path / filename
                if file_path.is_symlink():
                    continue
                language = detect_language(file_path)
                if not language:
                    continue
                relative = file_path.relative_to(root_path).as_posix()
                try:
                    source = _scan_file(file_path, relative, language, config)
                except OSError as exc:
                    result.errors.append(f"{relative}: {exc}")
                    continue
                files[relative] = source
    except OSError as exc:
        result.errors.append(f"目录遍历失败: {exc}")
    result.files = files
    result.frameworks = detect_project_frameworks(root_path)
    result.duration = time.perf_counter() - started
    return result
