"""Pure .htaccess skeleton generator (string-only, no file or network I/O)."""

from .generator import DEFAULT_HANDLER, HtaccessGenerator
from .spec import HtaccessSpec

__all__ = ["DEFAULT_HANDLER", "HtaccessGenerator", "HtaccessSpec"]
