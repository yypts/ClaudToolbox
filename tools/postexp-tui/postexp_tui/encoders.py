"""Local encoding and formatting helpers (pure standard library).

No helper in this module opens a network connection, reads a target, executes
code or calls an external process.
"""
from __future__ import annotations

import base64
import json
import urllib.parse

from .protocol_builder import gopher_skeleton, http_request_skeleton, resp_skeleton

__all__ = [
    "EncoderOperation",
    "ENCODER_OPERATIONS",
    "apply_operation",
    "url_encode",
    "url_decode",
    "base64_encode",
    "base64_decode",
    "json_format",
    "json_minify",
    "json_escape",
]

# (id, label) pairs used by the Select widget and CLI/tests.
ENCODER_OPERATIONS: tuple[tuple[str, str], ...] = (
    ("url_encode", "URL 编码（单次）"),
    ("url_decode", "URL 解码（单次）"),
    ("url_encode_double", "URL 编码（双重）"),
    ("url_decode_double", "URL 解码（双重）"),
    ("base64_encode", "Base64 编码"),
    ("base64_decode", "Base64 解码"),
    ("json_format", "JSON 格式化"),
    ("json_minify", "JSON 压缩"),
    ("json_escape", "JSON 字符串转义"),
    ("resp", "RESP 协议骨架（仅展示）"),
    ("gopher", "gopher 封装骨架（仅展示）"),
    ("http", "HTTP 请求骨架（仅展示）"),
)
OPERATION_IDS: tuple[str, ...] = tuple(op_id for op_id, _ in ENCODER_OPERATIONS)
OPERATION_LABELS: dict[str, str] = dict(ENCODER_OPERATIONS)

# Kept as a dataclass-like alias in case callers want a typed description.
class EncoderOperation(tuple):
    """Backward-friendly alias: an operation is just an (id, label) tuple."""

    def __new__(cls, op_id: str, label: str):
        return super().__new__(cls, (op_id, label))


def url_encode(text: str, times: int = 1) -> str:
    value = text
    for _ in range(max(1, times)):
        value = urllib.parse.quote(value, safe="")
    return value


def url_decode(text: str, times: int = 1) -> str:
    value = text
    for _ in range(max(1, times)):
        value = urllib.parse.unquote(value)
    return value


def base64_encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def base64_decode(text: str) -> str:
    compact = "".join(text.split())
    padding = (-len(compact)) % 4
    raw = base64.b64decode(compact + "=" * padding, validate=False)
    return raw.decode("utf-8", errors="replace")


def json_format(text: str) -> str:
    parsed = json.loads(text)
    return json.dumps(parsed, ensure_ascii=False, indent=2, sort_keys=False)


def json_minify(text: str) -> str:
    parsed = json.loads(text)
    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))


def json_escape(text: str) -> str:
    # JSON string literal, including the surrounding quotes.
    return json.dumps(text, ensure_ascii=False)


# Mapping for direct handlers; protocol operations are listed separately below.
_HANDLERS = {
    "url_encode": lambda text: url_encode(text, 1),
    "url_decode": lambda text: url_decode(text, 1),
    "url_encode_double": lambda text: url_encode(text, 2),
    "url_decode_double": lambda text: url_decode(text, 2),
    "base64_encode": base64_encode,
    "base64_decode": base64_decode,
    "json_format": json_format,
    "json_minify": json_minify,
    "json_escape": json_escape,
    "resp": resp_skeleton,
    "gopher": gopher_skeleton,
    "http": http_request_skeleton,
}


def apply_operation(op_id: str, text: str) -> str:
    """Apply one local operation and return text (raises ValueError on bad input)."""
    handler = _HANDLERS.get(op_id)
    if handler is None:
        raise ValueError(f"未知操作：{op_id}")
    try:
        return handler(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 解析失败：{exc.msg}（第 {exc.lineno} 行，第 {exc.colno} 列）") from exc
    except Exception as exc:  # decode errors are surfaced to the UI, not hidden
        raise ValueError(f"操作失败：{exc}") from exc
