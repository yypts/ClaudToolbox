"""Built-in standard constant tables and pure-Python generators.

The YAML rule files refer to these generators by name.  Keeping generation in
code (rather than thousands of hex digits in YAML) makes the rules readable
while still allowing a user rule to supply an explicit ``hex`` value.
"""

from __future__ import annotations

import math
import struct

AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)


def _invert_table(table: bytes) -> bytes:
    out = bytearray(len(table))
    for index, value in enumerate(table):
        out[value] = index
    return bytes(out)


AES_INV_SBOX = _invert_table(AES_SBOX)

SM4_SBOX = bytes.fromhex(
    "d690e9fecce13db716b614c228fb2c05"
    "2b679a762abe04c3aa44132649860699"
    "9c4250f491ef987a33540b43edcfac62"
    "e4b31ca9c908e89580df94fa758f3fa6"
    "4707a7fcf37317ba83593c19e6854fa8"
    "686b81b27164da8bf8eb0f4b70569d35"
    "1e240e5e6358d1a225227c3b01217887"
    "d40046579fd327524c3602e7a0c4c89e"
    "eabf8ad240c738b5a3f7f2cef96115a1"
    "e0ae5da49b341a55ad933230f58cb1e3"
    "1df6e22e8266ca60c02923ab0d534e6f"
    "d5db3745defd8e2f03ff6a726d6c5b51"
    "8d1baf92bbddbc7f11d95c411f105ad8"
    "0ac13188a5cd7bbd2d74d012b8e5b4b0"
    "8969974a0c96777e65b9f109c56ec684"
    "18f07dec3adc4d2079ee5f3ed7cb3948"
)

DES_IP = bytes(
    [
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
    ]
)
DES_FP = bytes(
    [
        40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
    ]
)

BASE64_STANDARD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BASE64_URLSAFE = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
BASE64_IMAP = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,"

RC4_IDENTITY = bytes(range(256))


def _make_crc32_table(poly: int = 0xEDB88320) -> bytes:
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        table.append(c & 0xFFFFFFFF)
    return b"".join(struct.pack("<I", value) for value in table)


CRC32_TABLE = _make_crc32_table()


def _primes(count: int) -> list[int]:
    result: list[int] = []
    candidate = 2
    while len(result) < count:
        if all(candidate % p for p in result if p * p <= candidate):
            result.append(candidate)
        candidate += 1
    return result


# MD5 T[i] = floor(2**32 * abs(sin(i + 1)))
MD5_T = b"".join(
    struct.pack("<I", int(abs(math.sin(i + 1)) * (2**32)) & 0xFFFFFFFF) for i in range(64)
)
# SHA-256 K[i] = floor(2**32 * frac(cbrt(prime_i)))
SHA256_K = b"".join(
    struct.pack(">I", int(((p ** (1.0 / 3.0)) % 1.0) * (2**32)) & 0xFFFFFFFF)
    for p in _primes(64)
)
SHA1_K = b"".join(struct.pack(">I", value) for value in (0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6))
SHA256_IV = b"".join(
    struct.pack(">I", value)
    for value in (
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    )
)
MD5_IV = b"".join(
    struct.pack("<I", value)
    for value in (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
)
SHA1_IV = b"".join(
    struct.pack(">I", value)
    for value in (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
)
SM4_FK = b"".join(struct.pack(">I", value) for value in (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC))
SM4_CK = b"".join(
    struct.pack(">I", ((4 * i * 7) & 0xFF) << 24 | (((4 * i + 1) * 7) & 0xFF) << 16
                | (((4 * i + 2) * 7) & 0xFF) << 8 | (((4 * i + 3) * 7) & 0xFF))
    for i in range(32)
)
DES_E = bytes(
    [
        32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13,
        12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
        24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
    ]
)
DES_P = bytes(
    [
        16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
        2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
    ]
)
STANDARD_TABLES: dict[str, bytes] = {
    "aes_sbox": AES_SBOX,
    "aes_inv_sbox": AES_INV_SBOX,
    "sm4_sbox": SM4_SBOX,
    "des_ip": DES_IP,
    "des_fp": DES_FP,
    "des_e": DES_E,
    "des_p": DES_P,
    "base64_standard": BASE64_STANDARD,
    "base64_urlsafe": BASE64_URLSAFE,
    "base64_imap": BASE64_IMAP,
    "crc32_table": CRC32_TABLE,
    "md5_t": MD5_T,
    "md5_iv": MD5_IV,
    "sha1_k": SHA1_K,
    "sha1_iv": SHA1_IV,
    "sha256_k": SHA256_K,
    "sha256_iv": SHA256_IV,
    "sm4_fk": SM4_FK,
    "sm4_ck": SM4_CK,
    "rc4_identity": RC4_IDENTITY,
}


def resolve_generator(name: str) -> bytes:
    if name not in STANDARD_TABLES:
        raise KeyError(f"unknown constant generator: {name}")
    return STANDARD_TABLES[name]


def table_values(spec: dict, encoding: str = "hex") -> bytes:
    """Resolve a rule table entry to bytes.

    Supported keys: ``generator`` (built-in name), ``hex``, ``ascii`` (UTF-8).
    Explicit values win over generators, which makes user overrides trivial.
    """
    if "hex" in spec:
        return bytes.fromhex(str(spec["hex"]).replace(" ", "").replace("\n", ""))
    if "ascii" in spec:
        return str(spec["ascii"]).encode("latin-1")
    if "generator" in spec:
        return resolve_generator(str(spec["generator"]))
    raise ValueError(f"table rule {spec.get('id')!r} has no value source")
