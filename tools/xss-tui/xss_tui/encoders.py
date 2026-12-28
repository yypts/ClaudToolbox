"""Pure local encoders/decoders used by the helper panel (no network)."""

from __future__ import annotations

import base64
import html
import re
import urllib.parse
from dataclasses import dataclass
from typing import Callable


def encode_html_decimal(text: str) -> str:
    mapping = {"&": "&#38;", "<": "&#60;", ">": "&#62;", '"': "&#34;", "'": "&#39;"}
    return text.translate(str.maketrans(mapping))


def encode_html_hex(text: str) -> str:
    mapping = {"&": "&#x26;", "<": "&#x3c;", ">": "&#x3e;", '"': "&#x22;", "'": "&#x27;"}
    return text.translate(str.maketrans(mapping))


def encode_html_named(text: str) -> str:
    mapping = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"}
    return text.translate(str.maketrans(mapping))


def encode_html_nosemi(text: str) -> str:
    mapping = {"<": "&#60", ">": "&#62", '"': "&#34", "'": "&#39"}
    return text.translate(str.maketrans(mapping))


def decode_html(text: str) -> str:
    return html.unescape(text)


def encode_url_single(text: str) -> str:
    return urllib.parse.quote(text, safe="")


def encode_url_double(text: str) -> str:
    return urllib.parse.quote(encode_url_single(text), safe="")


def decode_url(text: str) -> str:
    return urllib.parse.unquote(text)


def decode_url_double(text: str) -> str:
    return urllib.parse.unquote(urllib.parse.unquote(text))


def encode_js_unicode(text: str) -> str:
    return "".join(
        f"\\u{ord(char):04x}" if char.isascii() and char.isalpha() else char
        for char in text
    )


def encode_js_hex(text: str) -> str:
    return "".join(
        f"\\x{ord(char):02x}" if char.isascii() and char.isalpha() else char
        for char in text
    )


def decode_js_escapes(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        value = match.group(1) or match.group(2)
        try:
            codepoint = int(value, 16)
            if 0 <= codepoint <= 0x10FFFF:
                return chr(codepoint)
        except Exception:
            pass
        return match.group(0)

    return re.sub(
        r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})",
        replace,
        text,
    )


def encode_base64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def decode_base64(text: str) -> str:
    cleaned = re.sub(r"\s+", "", text)
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    raw = base64.b64decode(cleaned + padding, validate=True)
    return raw.decode("utf-8", errors="replace")


_CSS_MAP = {
    "<": "\\3c ",
    ">": "\\3e ",
    '"': "\\22 ",
    "'": "\\27 ",
    "(": "\\28 ",
    ")": "\\29 ",
    ":": "\\3a ",
    ";": "\\3b ",
    "/": "\\2f ",
    "&": "\\26 ",
    "\\": "\\\\",
}


def encode_css(text: str) -> str:
    return text.translate(str.maketrans(_CSS_MAP))


def decode_css(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            try:
                value = int(match.group(1), 16)
                if value == 0 or value > 0x10FFFF:
                    return "\ufffd"
                return chr(value)
            except ValueError:
                return match.group(0)
        return match.group(2)

    return re.sub(
        r"\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?|\\([^\n\r\f0-9a-fA-F])",
        replace,
        text,
    )


def _byte_row(label: str, data: bytes) -> str:
    chunks: list[str] = []
    for index, byte in enumerate(data):
        if index and index % 16 == 0:
            chunks.append("\n        ")
        chunks.append(f"{byte:02x} ")
    return f"{label}: {' '.join(''.join(chunks).split())}"


def charset_view(text: str) -> str:
    rows = [f"文本：{text!r}"]
    rows.append("ASCII : " + (text.encode("ascii", "backslashreplace").decode("ascii") or "（空）"))
    rows.append(_byte_row("ASCII 字节 ", text.encode("ascii", "backslashreplace")))
    rows.append(
        "Latin-1: "
        + (
            text.encode("latin-1", "backslashreplace").decode("latin-1")
            or "（空）"
        )
    )
    rows.append(_byte_row("Latin-1 字节", text.encode("latin-1", "backslashreplace")))
    rows.append("UTF-8: " + (text.encode("utf-8", "backslashreplace").decode("utf-8") or "（空）"))
    rows.append(_byte_row("UTF-8 字节 ", text.encode("utf-8")))
    return "\n".join(rows)


def _not_supported(_: str) -> str:
    raise ValueError("该编码仅支持编码方向")


@dataclass(frozen=True)
class CodecSpec:
    id: str
    name: str
    description: str
    encode: Callable[[str], str]
    decode: Callable[[str], str] | None = None
    is_charset_view: bool = False

    def decode_text(self, text: str) -> str:
        if self.decode is None:
            return "该编码方式没有解码方向或仅作字节视图。"
        return self.decode(text)

    def searchable_text(self) -> str:
        return f"{self.id} {self.name} {self.description} 编码 解码 codec"


CODECS: tuple[CodecSpec, ...] = (
    CodecSpec("html_decimal", "HTML 十进制实体", "把 & < > 引号转成 &#NN; 数字实体。", encode_html_decimal, decode_html),
    CodecSpec("html_hex", "HTML 十六进制实体", "把语法字符转成 &#xNN; 十六进制实体。", encode_html_hex, decode_html),
    CodecSpec("html_named", "HTML 命名实体", "使用 &lt; &gt; &quot; &apos; 等命名实体。", encode_html_named, decode_html),
    CodecSpec("html_nosemi", "HTML 实体（无分号）", "省略数字实体分号的无分号写法。", encode_html_nosemi, decode_html),
    CodecSpec("url_single", "URL 单次编码", "对全部非 unreserved 字符做 percent-encoding。", encode_url_single, decode_url),
    CodecSpec("url_double", "URL 双重编码", "连续两次 percent-encoding。", encode_url_double, decode_url_double),
    CodecSpec("js_unicode", "JS Unicode 转义", "把 ASCII 字母转为 \\uXXXX。", encode_js_unicode, decode_js_escapes),
    CodecSpec("js_hex", "JS 十六进制转义", "把 ASCII 字母转为 \\xNN。", encode_js_hex, decode_js_escapes),
    CodecSpec("base64", "Base64", "UTF-8 文本与 Base64 互转。", encode_base64, decode_base64),
    CodecSpec("css_escape", "CSS 转义", "把语法字符转为 CSS 十六进制转义。", encode_css, decode_css),
    CodecSpec("charset_view", "字符集字节视图", "查看文本的 ASCII / Latin-1 / UTF-8 字节。", charset_view, None, True),
)

_CODEC_INDEX = {codec.id: codec for codec in CODECS}


def get_codec(codec_id: str) -> CodecSpec | None:
    return _CODEC_INDEX.get(codec_id)


def codec_names() -> list[tuple[str, str]]:
    return [(codec.name, codec.id) for codec in CODECS]


__all__ = [
    "CodecSpec",
    "CODECS",
    "get_codec",
    "codec_names",
    "encode_html_decimal",
    "encode_html_hex",
    "encode_html_named",
    "encode_html_nosemi",
    "decode_html",
    "encode_url_single",
    "encode_url_double",
    "decode_url",
    "decode_url_double",
    "encode_js_unicode",
    "encode_js_hex",
    "decode_js_escapes",
    "encode_base64",
    "decode_base64",
    "encode_css",
    "decode_css",
    "charset_view",
]
