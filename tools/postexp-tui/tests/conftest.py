"""Shared fixtures for postexp-tui tests (stdlib + pytest only)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from postexp_tui.config_loader import load_registry  # noqa: E402


@pytest.fixture(scope="session")
def builtin_registry():
    """Registry with only the built-in Python plugins (no user/project overlay)."""
    return load_registry(use_project=False, use_user=False, use_package_presets=False)
