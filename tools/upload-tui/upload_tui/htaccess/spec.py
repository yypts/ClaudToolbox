"""Data model for the .htaccess skeleton generator."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class HtaccessSpec:
    """Options that shape a text-only ``.htaccess`` skeleton.

    Empty extension/handler/path values are preserved as visible placeholders
    instead of being filled with real targets.
    """

    extension: str = ".jpg"
    handler: str = "application/x-httpd-php"
    add_type: bool = True
    add_handler: bool = False
    set_handler: bool = False
    set_handler_filesmatch: bool = True
    auto_prepend: bool = False
    target_path: str = "{TARGET_PATH}"
    use_ifmodule: bool = False
    header_comment: bool = True
