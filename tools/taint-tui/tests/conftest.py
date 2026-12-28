from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from taint_tui.core.binary_loader import load_binary, make_disasm
from taint_tui.core.config import AppConfig
from taint_tui.core.func_detect import detect_functions
from taint_tui.core.rules import load_rules
from taint_tui.taint.cross_func import run_static_analysis

SAMPLES = ROOT / "samples"


@pytest.fixture(scope="session")
def rules_bundle():
    return load_rules()


@pytest.fixture
def config(tmp_path):
    return AppConfig(
        max_propagation_depth=64,
        max_paths=100,
        max_rounds=8,
        cache_dir=str(tmp_path / "cache"),
        rules_dir=str(tmp_path / "rules"),
        cache_enabled=True,
    )


@pytest.fixture
def analyze_sample(rules_bundle, config):
    cache: dict[str, object] = {}

    def _analyze(name: str):
        if name not in cache:
            loaded = load_binary(str(SAMPLES / name))
            disasm = make_disasm(loaded)
            functions = detect_functions(loaded, disasm)
            result = run_static_analysis(loaded, disasm, functions, rules_bundle, config)
            cache[name] = (loaded, disasm, functions, result)
        return cache[name]

    return _analyze
