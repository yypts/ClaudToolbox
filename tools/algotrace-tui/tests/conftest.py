from __future__ import annotations

from pathlib import Path

import pytest

from algotrace_tui.core.analysis import Analyzer
from algotrace_tui.core.config import AppConfig

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "examples" / "bin"


@pytest.fixture
def analyzer(tmp_path):
    cfg = AppConfig.load(home=tmp_path / "home")
    return Analyzer(config=cfg)


@pytest.fixture
def sample():
    def _sample(name: str) -> Path:
        path = BIN / name
        assert path.is_file(), f"missing fixture binary: {path}"
        return path
    return _sample
