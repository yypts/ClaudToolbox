from __future__ import annotations

import pytest

from upload_tui.core.registry import Registry


@pytest.fixture
def registry(tmp_path):
    return Registry(project_dir=tmp_path / "project", user_dir=tmp_path / "user")
