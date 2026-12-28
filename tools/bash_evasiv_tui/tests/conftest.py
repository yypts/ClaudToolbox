from __future__ import annotations

import pytest

from bash_evasiv_tui.pipeline import Pipeline
from bash_evasiv_tui.recommender import Recommender
from bash_evasiv_tui.registry import Registry


@pytest.fixture(scope="session")
def registry() -> Registry:
    return Registry.load(user_extensions=False)


@pytest.fixture()
def pipeline() -> Pipeline:
    return Pipeline()


@pytest.fixture()
def recommender(registry: Registry) -> Recommender:
    return Recommender(registry)
