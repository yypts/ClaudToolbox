"""Parse-result cache under ~/.audit-tui/cache (never inside the project)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from ..parser.base import (
    PARSER_SCHEMA_VERSION,
    FileAnalysis,
    analysis_from_payload,
    analysis_payload,
)
from .model import SourceFile
from .scanner import project_hash


class ParseCache:
    """Content-addressable parse cache keyed by path + content hash.

    The cache stores structural data only (never source text or target code).
    One file changing invalidates just that file's entry.
    """

    def __init__(self, cache_root: str | Path, project_root: str | Path) -> None:
        self.cache_root = Path(cache_root).expanduser()
        self.project_root = Path(project_root).expanduser().resolve()
        self.project_key = project_hash(self.project_root)
        self.base = self.cache_root / self.project_key
        self.errors: list[str] = []

    def _key(self, source_file: SourceFile) -> str:
        raw = f"{source_file.path}\0{source_file.sha256}"
        return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()

    def _path(self, source_file: SourceFile, mode: str) -> Path:
        return self.base / mode / f"{self._key(source_file)}.json"

    def load(self, source_file: SourceFile, mode: str) -> FileAnalysis | None:
        path = self._path(source_file, mode)
        if not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("schema") != PARSER_SCHEMA_VERSION:
            return None
        if payload.get("kind") != "parse":
            return None
        cached_file = payload.get("analysis", {}).get("file", {})
        if cached_file.get("sha256") != source_file.sha256:
            return None
        if cached_file.get("path") != source_file.path:
            return None
        cached_mode = cached_file.get("parse_mode")
        if mode == "treesitter":
            # A tree-sitter run may legitimately cache a per-file fallback
            # result when a grammar is unavailable.
            if cached_mode not in {"treesitter", "fallback"}:
                return None
        elif cached_mode != mode:
            return None
        try:
            analysis = analysis_from_payload(payload["analysis"])
        except (KeyError, TypeError, ValueError):
            return None
        # Preserve the scanner's current metadata, but copy parse state.
        source_file.parse_mode = analysis.file.parse_mode
        source_file.parse_errors = list(analysis.parse_errors)
        analysis.file = source_file
        return analysis

    def save(self, analysis: FileAnalysis, mode: str) -> bool:
        try:
            self.base.mkdir(parents=True, exist_ok=True)
            mode_dir = self.base / mode
            mode_dir.mkdir(parents=True, exist_ok=True)
            path = self._path(analysis.file, mode)
            payload: dict[str, Any] = {
                "schema": PARSER_SCHEMA_VERSION,
                "kind": "parse",
                "mode": mode,
                "analysis": analysis_payload(analysis),
            }
            temp = path.with_suffix(".json.tmp")
            temp.write_text(
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                encoding="utf-8",
            )
            os.replace(temp, path)
            return True
        except OSError as exc:
            self.errors.append(str(exc))
            return False
