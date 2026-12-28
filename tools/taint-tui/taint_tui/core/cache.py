"""Analysis cache: ~/.taint-tui/cache/<sha256>/analysis.json.

Only JSON is read back (never pickle or executable content).  A cache hit is
valid only when the binary hash, analyzer version, effective rules digest and
analysis-affecting config fields all match.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .config import AppConfig
from .model import ANALYZER_VERSION, AnalysisResult, dataclass_from_dict, dataclass_to_dict

CACHE_FORMAT = 1


def analysis_signature(binary_sha256: str, config: AppConfig, rules_digest: str) -> dict:
    return {
        "cache_format": CACHE_FORMAT,
        "analyzer_version": ANALYZER_VERSION,
        "sha256": binary_sha256,
        "rules_digest": rules_digest,
        "limits": {
            "max_propagation_depth": config.max_propagation_depth,
            "max_paths": config.max_paths,
            "max_rounds": config.max_rounds,
            "max_functions": config.max_functions,
            "max_blocks_per_function": config.max_blocks_per_function,
            "max_instructions_per_function": config.max_instructions_per_function,
        },
    }


def signature_key(signature: dict) -> str:
    return hashlib.sha256(json.dumps(signature, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


class AnalysisCache:
    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.root = config.resolved_cache_dir()

    def entry_dir(self, sha256: str) -> Path:
        # sha256 is hex from hashlib; still constrain to avoid path traversal.
        safe = "".join(c for c in sha256.lower() if c in "0123456789abcdef")
        return self.root / safe

    def load(self, signature: dict) -> AnalysisResult | None:
        sha = str(signature.get("sha256", ""))
        if not sha:
            return None
        path = self.entry_dir(sha) / "analysis.json"
        if not path.is_file():
            return None
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
        if not isinstance(envelope, dict) or envelope.get("format") != CACHE_FORMAT:
            return None
        if envelope.get("key") != signature_key(signature):
            return None
        result = envelope.get("result")
        if not isinstance(result, dict):
            return None
        try:
            return dataclass_from_dict(AnalysisResult, result)
        except Exception:
            return None

    def save(self, signature: dict, result: AnalysisResult) -> Path | None:
        if not self.config.cache_enabled:
            return None
        sha = str(signature.get("sha256", ""))
        if not sha:
            return None
        entry = self.entry_dir(sha)
        try:
            entry.mkdir(parents=True, exist_ok=True)
            target = entry / "analysis.json"
            envelope = {
                "format": CACHE_FORMAT,
                "key": signature_key(signature),
                "signature": signature,
                "result": dataclass_to_dict(result),
            }
            tmp = target.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(envelope, ensure_ascii=False, indent=1), encoding="utf-8")
            tmp.replace(target)
            return target
        except OSError:
            return None
