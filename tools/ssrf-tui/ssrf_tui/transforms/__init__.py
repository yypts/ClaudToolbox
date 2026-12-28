"""Transform plugin package.

Every bypass technique is an independent :class:`Transform` subclass grouped by
category.  The UI loads them exclusively through :mod:`ssrf_tui.registry`.
"""

from .base import Transform
from . import cloud, encoding, host_dns, ip, redirect, scheme, url_parsing

BUILTIN_TRANSFORM_CLASSES = [
    *ip.TRANSFORMS,
    *url_parsing.TRANSFORMS,
    *scheme.TRANSFORMS,
    *encoding.TRANSFORMS,
    *redirect.TRANSFORMS,
    *host_dns.TRANSFORMS,
    *cloud.TRANSFORMS,
]

__all__ = ["Transform", "BUILTIN_TRANSFORM_CLASSES"]
