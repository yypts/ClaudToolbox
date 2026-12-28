"""Built-in browser profiles."""

from __future__ import annotations

from typing import Iterable

from .base import BrowserProfile
from .chrome import ChromeProfile
from .edge import EdgeProfile
from .firefox import FirefoxProfile
from .ie import LegacyIEProfile
from .safari import SafariProfile


def load_builtin_browsers() -> list[BrowserProfile]:
    return [
        ChromeProfile(),
        FirefoxProfile(),
        SafariProfile(),
        EdgeProfile(),
        LegacyIEProfile(),
    ]


def browser_ids(browsers: Iterable[BrowserProfile]) -> list[str]:
    return [browser.id for browser in browsers]


__all__ = [
    "BrowserProfile",
    "ChromeProfile",
    "FirefoxProfile",
    "SafariProfile",
    "EdgeProfile",
    "LegacyIEProfile",
    "load_builtin_browsers",
    "browser_ids",
]
