"""Language-specific pure skeleton builders."""

from __future__ import annotations

from .asp import build_asp
from .aspx import build_aspx
from .jsp import build_jsp
from .perl import build_perl
from .php import build_php
from .python import build_python

BUILDERS = {
    "php": build_php,
    "jsp": build_jsp,
    "asp": build_asp,
    "aspx": build_aspx,
    "perl": build_perl,
    "python": build_python,
}

__all__ = ["BUILDERS", "build_asp", "build_aspx", "build_jsp", "build_perl", "build_php", "build_python"]
