"""safe-linking helpers: PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr.

On 64-bit glibc 2.32+ both tcache->next and fastbin fd use this encoding.
All values are plain integers here; no memory is touched.
"""

from __future__ import annotations

from dataclasses import dataclass

MASK64 = (1 << 64) - 1


def protect(pos: int, ptr: int) -> int:
    return ((pos >> 12) ^ ptr) & MASK64


def reveal(pos: int, value: int) -> int:
    return ((pos >> 12) ^ value) & MASK64


def encode_u64(value: int) -> bytes:
    return (value & MASK64).to_bytes(8, "little")


def decode_u64(raw: bytes | None) -> int | None:
    if raw is None or len(raw) < 8:
        return None
    return int.from_bytes(raw[:8], "little")


def protect_fd(pos: int, target: int | None = None) -> bytes:
    """Encode a target address as an 8-byte little-endian stored fd."""
    return encode_u64(protect(pos, target or 0))


def reveal_fd(pos: int, raw: bytes | None) -> int | None:
    """Decode an 8-byte stored fd under safe-linking. None if unparseable."""
    value = decode_u64(raw)
    if value is None:
        return None
    return reveal(pos, value)


def looks_canonical(value: int) -> bool:
    if value == 0:
        return True
    # User-space x86_64 canonical-looking ranges used only as a heuristic.
    return (
        0x0000_0000_0040_0000 <= value < 0x0000_8000_0000_0000
        or 0xFFFF_8000_0000_0000 <= value <= MASK64
    )


def looks_plain_pointer(value: int) -> bool:
    """Heuristic: does a 64-bit value look like a user-space pointer itself?

    Encoded safe-linking values can coincidentally fall in these ranges, so the
    caller only uses this after ruling out a decoded value that is already
    known (another chunk, a simulated address, or TARGET).
    """
    return (
        0x400000 <= value < 0x600000
        or 0x550000000000 <= value < 0x600000000000
        or 0x7F0000000000 <= value < 0x800000000000
    )


@dataclass
class FdAssessment:
    is_encoded: bool
    raw: int | None
    decoded: int | None
    expected_encoded: int | None
    reason: str = ""


def assess_fd(pos: int, raw: bytes | None, known_addresses: set[int]) -> FdAssessment:
    """Classify a stored fd for a 2.32+ chunk.

    This is deliberately heuristic.  It flags clear plaintext pointers so that
    a user who typed an address by hand gets a warning and the encoded preview.
    """
    raw_val = decode_u64(raw)
    if raw_val is None:
        return FdAssessment(True, None, None, None, "fd 未填写或不足 8 字节，不判断")
    decoded = reveal(pos, raw_val)
    if decoded == 0 or decoded in known_addresses:
        return FdAssessment(True, raw_val, decoded, protect(pos, raw_val))
    if raw_val in known_addresses:
        return FdAssessment(
            False, raw_val, decoded, protect(pos, raw_val),
            "fd 等于已建模地址的明文值",
        )
    if looks_plain_pointer(raw_val):
        return FdAssessment(
            False, raw_val, decoded, protect(pos, raw_val),
            "fd 本身看起来就是用户态指针（未编码），解码结果不是已建模地址",
        )
    if looks_canonical(raw_val) and not looks_canonical(decoded):
        return FdAssessment(
            False, raw_val, decoded, protect(pos, raw_val),
            "fd 看起来是明文指针，解码结果不是常见地址",
        )
    return FdAssessment(True, raw_val, decoded, protect(pos, raw_val))


def encode_preview(pos_text: str, target_text: str) -> str:
    """Return a human-readable preview, or an explanation if not numeric."""
    from .hexedit import parse_addr

    pos = parse_addr(pos_text)
    target = parse_addr(target_text)
    if pos is None or target is None:
        return f"(pos >> 12) ^ {target_text or '{TARGET}'}  [需要数值地址才能计算]"
    enc = protect(pos, target)
    return f"0x{enc:016x}  (小端字节序: {encode_u64(enc).hex()})"
