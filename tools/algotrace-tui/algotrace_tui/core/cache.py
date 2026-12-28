"""Content-addressed analysis cache.

The cache key covers the input SHA-256, analyser version, active rules
fingerprint and analysis options.  Template changes do not invalidate the
structural analysis; skeletons are cheap to regenerate.  User rule edits do
invalidate it, which is the safe behaviour.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from .config import VERSION, AppConfig
from .model import AnalysisResult, result_from_dict, result_to_dict


class AnalysisCache:
    def __init__(self, config: AppConfig, enabled: bool | None = None) -> None:
        self.config = config
        self.enabled = config.use_cache if enabled is None else enabled
        self.hits = 0
        self.misses = 0

    @staticmethod
    def key(sha256: str, rules_fingerprint: str, options: dict[str, Any] | None = None) -> str:
        payload = {
            "sha256": sha256,
            "version": VERSION,
            "rules": rules_fingerprint,
            "options": options or {},
            "schema": 2,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def entry_dir(self, sha256: str) -> Path:
        return self.config.cache_dir / sha256

    def path_for(self, sha256: str) -> Path:
        return self.entry_dir(sha256) / "analysis.json"

    def load(self, sha256: str, rules_fingerprint: str, options: dict[str, Any] | None = None) -> AnalysisResult | None:
        if not self.enabled:
            self.misses += 1
            return None
        path = self.path_for(sha256)
        if not path.is_file():
            self.misses += 1
            return None
        expected = self.key(sha256, rules_fingerprint, options)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            self.misses += 1
            return None
        if data.get("cache_key") != expected:
            self.misses += 1
            return None
        try:
            result = result_from_dict(data["result"])
        except Exception:
            self.misses += 1
            return None
        result.cache_hit = True
        result.cache_key = expected
        self.hits += 1
        return result

    def save(
        self,
        sha256: str,
        rules_fingerprint: str,
        result: AnalysisResult,
        options: dict[str, Any] | None = None,
    ) -> Path | None:
        if not self.enabled:
            return None
        self.config.cache_dir.mkdir(parents=True, exist_ok=True)
        directory = self.entry_dir(sha256)
        directory.mkdir(parents=True, exist_ok=True)
        path = self.path_for(sha256)
        key = self.key(sha256, rules_fingerprint, options)
        payload = {
            "sha256": sha256,
            "cache_key": key,
            "version": VERSION,
            "saved_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "result": result_to_dict(result),
        }
        tmp = directory / f"analysis.json.tmp.{os.getpid()}"
        try:
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, path)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass
            return None
        return path

    def clear(self, sha256: str | None = None) -> None:
        if sha256 is None:
            if self.config.cache_dir.is_dir():
                for child in self.config.cache_dir.iterdir():
                    if child.is_dir():
                        for item in child.iterdir():
                            if item.name.startswith("analysis.json"):
                                item.unlink(missing_ok=True)
            return
        directory = self.entry_dir(sha256)
        if directory.is_dir():
            for item in directory.iterdir():
                if item.name.startswith("analysis.json"):
                    item.unlink(missing_ok=True)
