"""Visual protocol skeletons: RESP, gopher wrapper and HTTP request.

Everything here is pure string construction for display.  Nothing is encoded
into a real packet, resolved, connected or sent.  CRLF sequences in RESP output
are shown as literal ``\\r\\n`` so the structure stays on screen.
"""
from __future__ import annotations

import shlex
import urllib.parse

__all__ = ["resp_skeleton", "gopher_skeleton", "http_request_skeleton"]

_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _tokens(text: str) -> list[str]:
    stripped = " ".join(line.strip() for line in text.splitlines() if line.strip())
    if not stripped:
        return []
    try:
        return shlex.split(stripped, posix=True)
    except ValueError:
        # Unbalanced quotes in a hand-written skeleton: fall back to a simple
        # whitespace split so the visualization still works.
        return stripped.split()


def resp_skeleton(text: str) -> str:
    """Return a literal-escaped RESP array skeleton for an inline command."""
    tokens = _tokens(text)
    if not tokens:
        return "（输入为空：RESP 示意需要一个内联命令，例如 SET {KEY} \"{VALUE}\"）"
    parts = [f"*{len(tokens)}"]
    for token in tokens:
        length = len(token.encode("utf-8"))
        parts.append(f"${length}")
        parts.append(token)
    return "\\r\\n".join(parts) + "\\r\\n"


def gopher_skeleton(text: str, host: str = "{HOST}", port: str = "{PORT}") -> str:
    """Return a gopher URL skeleton plus a RESP visualization and URL example."""
    resp = resp_skeleton(text)
    encoded = urllib.parse.quote(resp, safe="")
    return (
        f"gopher://{host}:{port}/_{{RESP}}\n"
        "\n"
        "{RESP}（结构示意，\\r\\n 以字面量显示）=\n"
        f"{resp}\n"
        "\n"
        "URL 编码示意（HOST/PORT 仍为占位符；未发送）=\n"
        f"gopher://{host}:{port}/_{encoded}"
    )


def _split_first_line(first: str) -> tuple[str, str, list[str]]:
    """Return (method, target, remaining_first_line_tokens)."""
    stripped = first.strip()
    parts = stripped.split()
    if parts and parts[0].upper() in _HTTP_METHODS:
        method = parts[0].upper()
        rest = parts[1:]
        if rest and rest[-1].upper().startswith("HTTP/"):
            rest = rest[:-1]
        target = " ".join(rest) if rest else "/"
        return method, target, []
    if stripped.startswith(("{", "[")):
        return "POST", "/", [stripped]
    # A bare path or arbitrary target is treated as a GET target.
    return "GET", stripped or "/", []


def http_request_skeleton(text: str, host: str = "{HOST}") -> str:
    """Build a minimal HTTP/1.1 request skeleton from method/path/body text."""
    lines = [line.rstrip() for line in text.strip("\n").splitlines()]
    lines = [line for line in lines]
    if not lines or not any(line.strip() for line in lines):
        method, target, inline_body = "GET", "/", []
        rest: list[str] = []
    else:
        # Skip leading blank lines but keep interior blanks.
        while lines and not lines[0].strip():
            lines.pop(0)
        first = lines[0] if lines else "/"
        method, target, inline_body = _split_first_line(first)
        rest = lines[1:]

    headers: list[str] = []
    body: list[str] = list(inline_body)
    in_body = False
    for line in rest:
        if in_body:
            body.append(line)
            continue
        if not line.strip():
            in_body = True
            continue
        if ":" in line and not line.lstrip().startswith(("{", "[")):
            headers.append(line.strip())
            continue
        in_body = True
        body.append(line)

    header_names = {h.split(":", 1)[0].strip().casefold() for h in headers if ":" in h}
    output = [f"{method} {target} HTTP/1.1"]
    if "host" not in header_names:
        output.append(f"Host: {host}")
    output.extend(headers)
    if "connection" not in header_names:
        output.append("Connection: close")
    body_text = "\n".join(body).strip("\n")
    if body_text.strip():
        if "content-type" not in header_names:
            stripped_body = body_text.lstrip()
            output.append(
                "Content-Type: application/json"
                if stripped_body.startswith(("{", "["))
                else "Content-Type: text/plain"
            )
        output.append("")
        output.append(body_text)
    return "\n".join(output)
