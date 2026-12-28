from __future__ import annotations

import pytest

from tests.helpers import EXAMPLES


@pytest.fixture
def express_demo():
    return EXAMPLES / "express-demo"


@pytest.fixture
def flask_demo():
    return EXAMPLES / "flask-demo"


@pytest.fixture
def laravel_demo():
    return EXAMPLES / "laravel-demo"


@pytest.fixture
def spring_demo():
    return EXAMPLES / "spring-demo"


@pytest.fixture
def go_demo():
    return EXAMPLES / "go-demo"
