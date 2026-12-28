"""postexp-tui — authorized-testing post-exploitation command skeleton builder.

Offline by construction: only the Python standard library and CustomTkinter
are used, and every command/API skeleton is a local string.  No target is
contacted, scanned, authenticated, or modified by this package.
"""
from .constants import APP_NAME, APP_TAGLINE, APP_VERSION

__version__ = APP_VERSION
__all__ = ["APP_NAME", "APP_TAGLINE", "APP_VERSION", "__version__"]
