"""High-level static analysis pipeline with cache support."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from .binary_loader import BinaryLoadError, LoadedBinary, load_binary, make_disasm
from .cache import AnalysisCache, analysis_signature
from .config import AppConfig, load_config
from .disasm_engine import DisasmEngine
from .func_detect import detect_functions
from .model import AnalysisResult
from .rules import RulesBundle, load_rules
from ..taint.cross_func import TaintAnalyzer


@dataclass
class AnalysisOutcome:
    loaded: LoadedBinary
    disasm: DisasmEngine
    result: AnalysisResult
    cache_hit: bool = False
    cache_path: str = ""
    logs: list[str] = field(default_factory=list)
    rules: RulesBundle | None = None
    config: AppConfig | None = None


def analyze_file(
    path: str,
    config: AppConfig | None = None,
    *,
    use_cache: bool = True,
    rules: RulesBundle | None = None,
) -> AnalysisOutcome:
    cfg = config or load_config()
    rules_bundle = rules or load_rules(cfg.resolved_rules_dir())
    p = Path(path).expanduser()
    if not p.is_file():
        raise BinaryLoadError(f"文件不存在: {path}")
    data = p.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    signature = analysis_signature(sha256, cfg, rules_bundle.digest)
    cache = AnalysisCache(cfg)
    logs: list[str] = []
    if use_cache and cfg.cache_enabled:
        cached = cache.load(signature)
        if cached is not None:
            loaded = load_binary(str(p))
            disasm = make_disasm(loaded)
            cached.binary.path = str(p)
            cache_file = str(cache.entry_dir(sha256) / "analysis.json")
            logs.append(f"[cache] 缓存命中：{cache_file}（跳过输入源识别与污点传播）")
            return AnalysisOutcome(
                loaded=loaded,
                disasm=disasm,
                result=cached,
                cache_hit=True,
                cache_path=cache_file,
                logs=logs,
                rules=rules_bundle,
                config=cfg,
            )
    loaded = load_binary(str(p))
    disasm = make_disasm(loaded)
    functions = detect_functions(loaded, disasm)
    analyzer = TaintAnalyzer(loaded, disasm, functions, rules_bundle, cfg)
    result = analyzer.analyze()
    cache_file = ""
    if use_cache and cfg.cache_enabled:
        saved = cache.save(signature, result)
        if saved is not None:
            cache_file = str(saved)
            logs.append(f"[cache] 缓存未命中或已更新：结果写入 {cache_file}")
    else:
        logs.append("[cache] 缓存已禁用（--no-cache 或 cache_enabled=false）")
    return AnalysisOutcome(
        loaded=loaded,
        disasm=disasm,
        result=result,
        cache_hit=False,
        cache_path=cache_file,
        logs=logs,
        rules=rules_bundle,
        config=cfg,
    )
