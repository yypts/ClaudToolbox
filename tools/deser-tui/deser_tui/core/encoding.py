"""Byte/string helpers shared by the format builders."""

from __future__ import annotations

import base64
import re
from typing import Iterable

PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")

# A small set of characters that are useful while hand-building payloads.
_ESCAPE_MAP = {
    "0": b"\x00",
    "n": b"\n",
    "r": b"\r",
    "t": b"\t",
    "\\": b"\\",
    '"': b'"',
    "'": b"'",
}


def hexdump(data: bytes, width: int = 16) -> str:
    """Return a classic hexdump with an ASCII gutter."""
    if not data:
        return "(empty)"
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part:<{width * 3 - 1}}  |{ascii_part}|")
    return "\n".join(lines)


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    compact = "".join(text.split())
    return base64.b64decode(compact, validate=True)


def find_placeholders(text: str) -> list[str]:
    seen: list[str] = []
    for match in PLACEHOLDER_RE.findall(text):
        if match not in seen:
            seen.append(match)
    return seen


def decode_byte_input(text: str) -> bytes:
    """Decode the escape syntax accepted by the bytes editor.

    ``\\xNN`` and the common C escapes are understood. All other text is UTF-8.
    A lone backslash followed by an unknown character is kept verbatim.
    """
    out = bytearray()
    plain = bytearray()

    def flush_plain() -> None:
        if plain:
            out.extend(plain.decode("utf-8"))
            plain.clear()

    i = 0
    while i < len(text):
        ch = text[i]
        if ch != "\\":
            plain.extend(ch.encode("utf-8"))
            i += 1
            continue
        if i + 1 >= len(text):
            plain.append(ord("\\"))
            break
        nxt = text[i + 1]
        if nxt == "x" and i + 3 < len(text) + 1 and re.fullmatch(r"[0-9a-fA-F]{2}", text[i + 2 : i + 4] or ""):
            flush_plain()
            out.append(int(text[i + 2 : i + 4], 16))
            i += 4
            continue
        if nxt in _ESCAPE_MAP:
            flush_plain()
            out.extend(_ESCAPE_MAP[nxt])
            i += 2
            continue
        plain.append(ord("\\"))
        i += 1
    flush_plain()
    return bytes(out)


def escape_byte_input(data: bytes) -> str:
    """Inverse-ish of decode_byte_input: readable escaped bytes for the editor."""
    out: list[str] = []
    for b in data:
        if b == 0:
            out.append("\\0")
        elif b == 10:
            out.append("\\n")
        elif b == 13:
            out.append("\\r")
        elif b == 9:
            out.append("\\t")
        elif b == 92:
            out.append("\\\\")
        elif 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def text_preview_bytes(data: bytes) -> str:
    """Decode payload bytes for the human-readable text pane, showing NUL as ``\\0``."""
    text = data.decode("utf-8", errors="backslashreplace")
    return text.replace("\x00", "\\0")


def unique(items: Iterable[str]) -> list[str]:
    result: list[str] = []
    for item in items:
        if item not in result:
            result.append(item)
    return result
