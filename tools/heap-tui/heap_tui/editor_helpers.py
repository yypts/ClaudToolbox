"""Pure helpers for the chunk / simulated-address editors.

These functions contain no GUI imports so they can be unit tested headlessly
and reused by any front-end.
"""

from __future__ import annotations

from .hexedit import parse_uint

DATA_MODE_HINT = {
    "hex": "hex: 连续十六进制字节，可含空格",
    "ascii": "ascii: Latin-1 字符（每字符一字节）",
    "int": "int: 8 字节小端整数（保存时补齐/截断为 8 字节）",
}

MAX_DATA_TARGET = 0x100000


def parse_target_length(text: str) -> int | None:
    """Parse an optional data target length. Empty string means no resize."""
    cleaned = (text or "").strip()
    if not cleaned:
        return None
    length = parse_uint(cleaned)
    if length > MAX_DATA_TARGET:
        raise ValueError(f"目标长度超过上限 0x{MAX_DATA_TARGET:x}")
    return length


def parse_fill_byte(text: str) -> int:
    """Parse a one-byte fill value; empty means 0x00."""
    cleaned = (text or "").strip()
    if not cleaned:
        return 0
    value = parse_uint(cleaned)
    if value > 0xFF:
        raise ValueError("填充字节需为 0x00–0xff 的单个字节")
    return value


def fit_data_length(data: bytes, target: int | None, fill: int = 0) -> bytes:
    if target is None:
        return data
    if len(data) >= target:
        return data[:target]
    return data + bytes([fill & 0xFF]) * (target - len(data))


def repeat_data_to_length(data: bytes, target: int, fill: int = 0) -> bytes:
    """Repeat ``data`` until ``target`` bytes; empty data uses the fill byte."""
    if target < 0:
        raise ValueError("目标长度不能为负")
    base = data if data else bytes([fill & 0xFF])
    if not base:
        return b""
    return (base * ((target + len(base) - 1) // len(base)))[:target]


def field_text(raw: bytes | None) -> str:
    """Render an fd/bk-like field for a text entry."""
    if raw is None:
        return ""
    if len(raw) == 8:
        return f"0x{int.from_bytes(raw, 'little'):x}"
    if raw and all(32 <= b < 127 for b in raw):
        return "ascii:" + raw.decode("ascii")
    return raw.hex()
