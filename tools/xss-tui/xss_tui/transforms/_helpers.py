"""Small HTML/JS token helpers used by transform plugins (no rendering)."""

from __future__ import annotations

import re

SCRIPT_FULL_RE = re.compile(r"^\s*<script\b[^>]*>(.*?)</script>\s*$", re.I | re.S)
SCRIPT_ANY_RE = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.I | re.S)
TAG_RE = re.compile(r"<([A-Za-z][A-Za-z0-9:-]*)([^<>]*?)(/?)>")
ATTR_RE = re.compile(
    r"""([^\s=/>"']+)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s>]+))?"""
)
CALL_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^()]*)\)")


def js_inner(payload: str) -> str:
    """Extract the JS body if the payload is exactly one script element."""

    match = SCRIPT_FULL_RE.match(payload)
    if match:
        return match.group(1).strip()
    return payload


def replace_script_bodies(payload: str, template: str) -> str:
    """Replace every script element using ``{code}`` as the inner-code slot."""

    if SCRIPT_ANY_RE.search(payload):
        return SCRIPT_ANY_RE.sub(lambda m: template.format(code=m.group(1)), payload)
    return template.format(code=js_inner(payload))


def parse_attrs(attr_text: str) -> list[tuple[str, str | None]]:
    attrs: list[tuple[str, str | None]] = []
    for match in ATTR_RE.finditer(attr_text):
        name = match.group(1)
        if name in {"/", ">"}:
            continue
        attrs.append((name, match.group(2)))
    return attrs


def _unquote(raw: str | None) -> tuple[str | None, str]:
    if raw is None:
        return None, ""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
        return raw[0], raw[1:-1]
    return "", raw


def _render_attr(name: str, raw: str | None, style: str) -> str:
    if raw is None:
        return name
    quote, value = _unquote(raw)
    if style == "keep":
        return f"{name}={raw}"
    if style == "unquoted":
        if value and not re.search(r"[\s\"'=<>`]", value):
            return f"{name}={value}"
        return f"{name}={raw}"
    if style == "single":
        if "'" in value:
            return f'{name}="{value}"' if '"' not in value else f"{name}={raw}"
        return f"{name}='{value}'"
    if style == "double":
        if '"' in value:
            return f"{name}='{value}'" if "'" not in value else f"{name}={raw}"
        return f'{name}="{value}"'
    if style == "backtick":
        if "`" not in value:
            return f"{name}=`{value}`"
        return f"{name}={raw}"
    return f"{name}={raw}"


def rewrite_first_tag(
    payload: str,
    *,
    tag_map=None,
    attr_style: str = "keep",
    attr_hook=None,
    swap_first_two: bool = False,
    slash_before_attrs: bool = False,
    only_tags: tuple[str, ...] = (),
    only_opening: bool = True,
) -> str:
    """Rewrite the first matching tag, preserving surrounding text."""

    for match in TAG_RE.finditer(payload):
        name = match.group(1)
        closing = payload[max(0, match.start() - 1) : match.start()] == "/"
        if only_opening and closing:
            continue
        if only_tags and name.lower() not in {tag.lower() for tag in only_tags}:
            continue
        attrs_text = match.group(2)
        attrs = parse_attrs(attrs_text)
        if swap_first_two and len(attrs) >= 2:
            attrs[0], attrs[1] = attrs[1], attrs[0]
        if attr_hook is not None:
            attrs = attr_hook(attrs)
        if attrs:
            rendered = " ".join(_render_attr(n, r, attr_style) for n, r in attrs)
        else:
            rendered = ""
        new_name = tag_map(name) if tag_map else name
        if slash_before_attrs:
            replacement = f"<{new_name}/{rendered}{match.group(3)}>"
        else:
            spacing = f" {rendered}" if rendered else ""
            replacement = f"<{new_name}{spacing}{match.group(3)}>"
        return payload[: match.start()] + replacement + payload[match.end() :]
    return payload


def safe_template(body: str, code: str, *, as_attr: bool = True) -> str:
    if as_attr:
        escaped = code.replace("&", "&amp;").replace('"', "&quot;")
        return body.replace("{code}", escaped)
    return body.replace("{code}", code)
