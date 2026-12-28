"""Hex / ASCII / integer conversion helpers for the editors."""

from __future__ import annotations

import re

_HEX_SEP = re.compile(r"[\s,_:]+")


def parse_uint(text: str) -> int:
    value = text.strip().replace("_", "")
    if not value:
        raise ValueError("数值为空")
    try:
        number = int(value, 0)
    except ValueError:
        # Allow plain hexadecimal like "7f123450" when it contains a-f.
        try:
            number = int(value, 16)
        except ValueError as exc:
            raise ValueError(f"无法解析数值: {text!r}") from exc
    if number < 0:
        raise ValueError("数值不能为负")
    return number


def parse_addr(text: str | None) -> int | None:
    if text is None:
        return None
    cleaned = str(text).strip()
    if not cleaned or cleaned.lower() in {"none", "null", "-", "{target}"}:
        return None
    try:
        return parse_uint(cleaned)
    except ValueError:
        return None


def format_addr(value: int) -> str:
    return f"0x{value:x}"


def parse_size(text: str) -> int:
    number = parse_uint(text)
    if number <= 0:
        raise ValueError("size 必须大于 0")
    if number > 0x100000:
        raise ValueError("size 超出模拟范围（上限 0x100000）")
    return number


def parse_hex_bytes(text: str) -> bytes:
    cleaned = text.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = _HEX_SEP.sub("", cleaned)
    if not cleaned:
        return b""
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise ValueError("十六进制数据包含非法字符")
    if len(cleaned) % 2:
        raise ValueError("十六进制数据必须是偶数个字符")
    return bytes.fromhex(cleaned)


def format_hex_bytes(data: bytes) -> str:
    return data.hex()


def parse_data(text: str, mode: str = "hex") -> bytes:
    mode = (mode or "hex").lower()
    if mode == "hex":
        return parse_hex_bytes(text)
    if mode == "ascii":
        try:
            return text.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise ValueError("ASCII 模式仅支持 Latin-1 字符") from exc
    if mode == "int":
        number = parse_uint(text)
        if number > (1 << 64) - 1:
            raise ValueError("整数模式最多 64 位")
        return number.to_bytes(8, "little")
    raise ValueError(f"未知数据模式: {mode}")


def format_data(data: bytes, mode: str = "hex") -> str:
    mode = (mode or "hex").lower()
    if mode == "hex":
        return data.hex()
    if mode == "ascii":
        return data.decode("latin-1")
    if mode == "int":
        if not data:
            return "0x0"
        number = int.from_bytes(data[:8].ljust(8, b"\x00"), "little")
        suffix = "  # 仅前 8 字节；保存会写为 8 字节小端" if len(data) > 8 else ""
        return f"0x{number:x}{suffix}"
    raise ValueError(f"未知数据模式: {mode}")


def parse_ptr_field(text: str | None) -> bytes | None:
    """Parse an fd/bk-like field. Empty => None.

    Accepts a hex integer (stored as 8 bytes little-endian) or ``ascii:...``
    for the symbolic arena markers the model uses for unsorted lists.
    """
    if text is None:
        return None
    cleaned = text.strip()
    if not cleaned or cleaned.lower() in {"none", "null", "-"}:
        return None
    if cleaned.lower().startswith("ascii:"):
        return cleaned[6:].encode("latin-1")
    number = parse_uint(cleaned)
    return (number & ((1 << 64) - 1)).to_bytes(8, "little")


def format_ptr_field(raw: bytes | None) -> str:
    if raw is None:
        return ""
    if len(raw) == 8:
        return f"0x{int.from_bytes(raw, 'little'):x}"
    if raw and all(32 <= b < 127 for b in raw):
        return "ascii:" + raw.decode("ascii")
    return "hex:" + raw.hex()


def parse_bytes_field(text: str | None) -> bytes | None:
    """Parse tcache_key-like field. Empty => None."""
    if text is None:
        return None
    cleaned = text.strip()
    if not cleaned or cleaned.lower() in {"none", "null", "-"}:
        return None
    if cleaned.lower().startswith("hex:"):
        return parse_hex_bytes(cleaned[4:])
    if cleaned.lower().startswith("ascii:"):
        return cleaned[6:].encode("latin-1")
    try:
        return parse_hex_bytes(cleaned)
    except ValueError:
        return cleaned.encode("latin-1")


def format_bytes_field(raw: bytes | None) -> str:
    if raw is None:
        return ""
    return raw.hex()


def content_preview(data: bytes, limit: int = 12) -> str:
    if not data:
        return "(空)"
    head = data[:limit].hex()
    return head + ("…" if len(data) > limit else "")


def printable_ascii(data: bytes, limit: int = 32) -> str:
    chunk = data[:limit]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
