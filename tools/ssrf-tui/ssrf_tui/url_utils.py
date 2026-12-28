"""Offline URL parsing and rendering helpers.

Only :mod:`urllib.parse` is used for quoting.  Nothing in this module resolves a
hostname, opens a network connection, or sends a request.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_KEEP: Any = object()

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):(.*)$", re.S)
_HOSTPORT_AFTER_COLON_RE = re.compile(r"^\d+(?:[/?#]|$)")


@dataclass(frozen=True)
class ParsedURL:
    """A deliberately small, lossless-enough view of a URL-like string."""

    raw: str
    scheme: str
    prefix: str
    has_authority: bool
    authority: str
    rest: str
    userinfo: str
    host: str
    port: str

    @property
    def hostport(self) -> str:
        return format_host(self.host) + (f":{self.port}" if self.port else "")

    @property
    def path(self) -> str:
        return self.rest.split("?", 1)[0].split("#", 1)[0]

    @property
    def tail(self) -> str:
        path = self.path
        return self.rest[len(path) :]

    def render(
        self,
        *,
        prefix: Any = _KEEP,
        authority: Any = _KEEP,
        rest: Any = _KEEP,
    ) -> str:
        new_prefix = self.prefix if prefix is _KEEP else prefix
        new_authority = self.authority if authority is _KEEP else authority
        new_rest = self.rest if rest is _KEEP else rest
        if self.has_authority:
            return f"{new_prefix}{new_authority}{new_rest}"
        return f"{new_prefix}{new_rest}"


def _split_authority(value: str) -> tuple[str, str]:
    for index, char in enumerate(value):
        if char in "/?#":
            return value[:index], value[index:]
    return value, ""


def _split_host_port(hostport: str) -> tuple[str, str, bool]:
    if hostport.startswith("["):
        end = hostport.find("]")
        if end != -1:
            host = hostport[1:end]
            tail = hostport[end + 1 :]
            port = tail[1:] if tail.startswith(":") else ""
            return host, port, True
    colon_count = hostport.count(":")
    if colon_count == 1:
        host, _, port = hostport.rpartition(":")
        return host, port, False
    return hostport, "", False


def parse_url(target: str) -> ParsedURL:
    """Split a URL-like string, tolerating protocol-relative and bare hosts."""

    scheme = ""
    prefix = ""
    has_authority = False
    authority = ""
    rest = target

    if target.startswith("//"):
        prefix = "//"
        has_authority = True
        authority, rest = _split_authority(target[2:])
    else:
        match = _SCHEME_RE.match(target)
        if match:
            candidate, after = match.groups()
            if after.startswith("//"):
                scheme = candidate
                prefix = f"{scheme}://"
                has_authority = True
                authority, rest = _split_authority(after[2:])
            elif _HOSTPORT_AFTER_COLON_RE.match(after) and (
                "." in candidate or candidate.lower() == "localhost"
            ):
                # "localhost:8080/path" and "example.com:443/" are host:port,
                # not scheme "localhost" / "example.com".
                prefix = ""
                has_authority = True
                authority, rest = _split_authority(target)
            else:
                scheme = candidate
                prefix = f"{scheme}:"
                has_authority = False
                authority = ""
                rest = after
        elif target and not target.startswith(("?", "#")):
            has_authority = True
            authority, rest = _split_authority(target)

    userinfo = ""
    host = ""
    port = ""
    if has_authority:
        if "@" in authority:
            userinfo, _, hostport = authority.rpartition("@")
        else:
            hostport = authority
        host, port, _ = _split_host_port(hostport)

    return ParsedURL(
        raw=target,
        scheme=scheme,
        prefix=prefix,
        has_authority=has_authority,
        authority=authority,
        rest=rest,
        userinfo=userinfo,
        host=host,
        port=port,
    )


def format_host(host: str) -> str:
    if not host:
        return ""
    if host.startswith("[") and host.endswith("]"):
        return host
    if ":" in host:
        return f"[{host}]"
    return host


def with_scheme(target: str, scheme: str) -> str:
    """Replace (or add) the scheme while preserving authority and path."""

    parsed = parse_url(target)
    if not parsed.has_authority:
        return target
    return f"{scheme}://{parsed.authority}{parsed.rest}"


def replace_host(
    target: str,
    new_host: str,
    *,
    keep_port: bool = True,
    keep_userinfo: bool = True,
    drop_port: bool = False,
) -> str:
    parsed = parse_url(target)
    if not parsed.has_authority:
        return target
    if not parsed.host and not parsed.hostport:
        return target
    userinfo = f"{parsed.userinfo}@" if (keep_userinfo and parsed.userinfo) else ""
    rendered_host = format_host(new_host)
    port = ""
    if keep_port and not drop_port and parsed.port:
        port = f":{parsed.port}"
    return parsed.render(authority=f"{userinfo}{rendered_host}{port}")


def drop_userinfo(target: str) -> str:
    parsed = parse_url(target)
    if not parsed.has_authority or not parsed.userinfo:
        return target
    return parsed.render(authority=parsed.hostport)


def replace_authority(target: str, authority: str) -> str:
    parsed = parse_url(target)
    if not parsed.has_authority:
        return target
    return parsed.render(authority=authority)


def replace_rest(target: str, rest: str) -> str:
    parsed = parse_url(target)
    return parsed.render(rest=rest)


def to_protocol_relative(target: str) -> str:
    parsed = parse_url(target)
    if not parsed.has_authority or not parsed.host:
        return target
    return f"//{parsed.authority}{parsed.rest}"


def strip_scheme(target: str) -> str:
    parsed = parse_url(target)
    if not parsed.has_authority or not parsed.scheme:
        return target
    return f"{parsed.authority}{parsed.rest}"


def scheme_and_sep_to_relative(target: str) -> str:
    """Convert ``http://host/`` to ``//host/`` (also accepts bare hosts)."""

    parsed = parse_url(target)
    if not parsed.has_authority or not parsed.host:
        return target
    return f"//{parsed.authority}{parsed.rest}"


def mixed_case(text: str) -> str:
    return "".join(char.upper() if index % 2 == 0 else char.lower() for index, char in enumerate(text))


# ---------------------------------------------------------------------------
# IPv4 parsing in the permissive inet_aton forms used by the bypass preset
# ---------------------------------------------------------------------------


def _parse_ipv4_part(part: str) -> int | None:
    if not part:
        return None
    lowered = part.lower()
    if lowered.startswith("0x"):
        digits = lowered[2:]
        if not digits or any(char not in "0123456789abcdef" for char in digits):
            return None
        return int(digits, 16)
    if len(part) > 1 and part.startswith("0"):
        if any(char not in "01234567" for char in part):
            return None
        return int(part, 8)
    if not part.isdigit():
        return None
    return int(part, 10)


def host_to_ipv4_int(host: str) -> int | None:
    """Return the unsigned 32-bit value for permissive IPv4 host forms."""

    if not host or ":" in host:
        return None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        value = _parse_ipv4_part(part)
        if value is None:
            return None
        values.append(value)

    if len(values) == 4:
        if any(value > 0xFF for value in values):
            return None
        a, b, c, d = values
        return (a << 24) | (b << 16) | (c << 8) | d
    if len(values) == 3:
        a, b, c = values
        if a > 0xFF or b > 0xFF or c > 0xFFFF:
            return None
        return (a << 24) | (b << 16) | c
    if len(values) == 2:
        a, b = values
        if a > 0xFF or b > 0xFFFFFF:
            return None
        return (a << 24) | b
    if values[0] > 0xFFFFFFFF:
        return None
    return values[0]


def int_to_ipv4(value: int) -> str:
    return ".".join(str((value >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def ipv4_octets(value: int) -> tuple[int, int, int, int]:
    return tuple((value >> shift) & 0xFF for shift in (24, 16, 8, 0))  # type: ignore[return-value]


def octal_octet(value: int) -> str:
    # Single octal digits are unambiguous without a leading zero and keep the
    # familiar 0177.0.0.1 spelling; larger values need the inet_aton prefix.
    if value < 8:
        return str(value)
    return "0" + format(value, "o")


def hex_octet(value: int) -> str:
    return "0x" + format(value, "x")


def shortest_ipv4(value: int) -> str:
    """Pick the shortest numeric inet_aton spelling for a 32-bit address."""

    a, b, c, d = ipv4_octets(value)
    candidates = [f"{a}.{b}.{c}.{d}"]
    third = (c << 8) | d
    candidates.append(f"{a}.{b}.{third}")
    rest = (b << 16) | (c << 8) | d
    candidates.append(f"{a}.{rest}")
    candidates.append(str(value))
    return min(candidates, key=len)


def map_ipv4_host(target: str, builder) -> str:
    """Apply ``builder(int)`` when the URL host is a permissive IPv4 value."""

    parsed = parse_url(target)
    if not parsed.has_authority:
        return target
    value = host_to_ipv4_int(parsed.host)
    if value is None:
        return target
    return replace_host(target, builder(value))


def encode_all(value: str) -> str:
    from urllib.parse import quote

    return quote(value, safe="")


def split_path_and_tail(rest: str) -> tuple[str, str]:
    path = rest.split("?", 1)[0].split("#", 1)[0]
    return path, rest[len(path) :]


def split_authority_parts(parsed: ParsedURL) -> tuple[str, str, str]:
    return parsed.userinfo, parsed.host, parsed.port
