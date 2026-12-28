"""C · Magic-byte / file-header forgery skeletons."""

from __future__ import annotations

from dataclasses import replace

from ..core.model import UploadPayload, UploadTransform
from ..core.utils import append_notes
from .base import ALL_PARSERS, make_transform

CATEGORY = "magic"


def _magic(prefix: bytes, note: str):
    def apply(payload: UploadPayload) -> UploadPayload:
        return replace(payload, magic_prefix=prefix, notes=append_notes(payload.notes, note))

    return apply


TRANSFORMS: list[UploadTransform] = [
    make_transform(
        id="magic_gif_prefix",
        name="GIF89a 前缀",
        category=CATEGORY,
        description="在载荷骨架前放置 GIF 签名 GIF89a；只有目标信任该头时才有比较价值。",
        applicable_when=["magic_bytes_check", "magic_and_ext_check", "ext_whitelist_image", "image_rerender"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"GIF89a", "魔术字节：GIF89a"),
        example="GIF89a{PAYLOAD}",
        risk_note="真实解析器可能继续检查图像结构或二次渲染；本工具不生成真实图片。",
    ),
    make_transform(
        id="magic_jpeg_prefix",
        name="JPEG 前缀（FF D8 FF E0）",
        category=CATEGORY,
        description="在骨架前放置 \xFF\xD8\xFF\xE0 的转义表示，模拟 JPEG 文件头。",
        applicable_when=["magic_bytes_check", "magic_and_ext_check", "ext_whitelist_image", "image_rerender"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"\xff\xd8\xff\xe0", "魔术字节：\\xFF\\xD8\\xFF\\xE0（JPEG/JFIF 骨架）"),
        example="\\xFF\\xD8\\xFF\\xE0{PAYLOAD}",
        risk_note="只有四个字节不等于合法 JPEG；二次渲染会丢弃尾部数据。",
    ),
    make_transform(
        id="magic_png_prefix",
        name="PNG 前缀（89 50 4E 47）",
        category=CATEGORY,
        description="放置 PNG 签名 \\x89PNG\\r\\n\\x1a\\n，作为文件头校验的探测骨架。",
        applicable_when=["magic_bytes_check", "magic_and_ext_check", "ext_whitelist_image", "image_rerender"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"\x89PNG\r\n\x1a\n", "魔术字节：\\x89PNG\\r\\n\\x1a\\n"),
        example="\\x89PNG\\r\\n\\x1a\\n{PAYLOAD}",
        risk_note="缺少 IHDR/IDAT/IEND 不是合法 PNG；仅作头部比较。",
    ),
    make_transform(
        id="magic_pdf_prefix",
        name="PDF 前缀（%PDF-1.4）",
        category=CATEGORY,
        description="放置 %PDF-1.4 文本文件头，用于测试基于 PDF 类型的上传白名单。",
        applicable_when=["magic_bytes_check", "magic_and_ext_check", "ext_whitelist_image"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"%PDF-1.4", "魔术字节：%PDF-1.4"),
        example="%PDF-1.4{PAYLOAD}",
        risk_note="缺少 PDF 对象结构；目标若做完整解析会拒绝。",
    ),
    make_transform(
        id="magic_bmp_prefix",
        name="BMP 前缀（BM）",
        category=CATEGORY,
        description="放置 BM 头，比较极简魔术字节校验与真实图像解析的差别。",
        applicable_when=["magic_bytes_check", "magic_and_ext_check", "ext_whitelist_image"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"BM", "魔术字节：BM"),
        example="BM{PAYLOAD}",
        risk_note="仅两个字节的头非常容易在结构校验中失败。",
    ),
    make_transform(
        id="magic_zip_prefix",
        name="ZIP 前缀（PK\\x03\\x04）",
        category=CATEGORY,
        description="放置 ZIP 本地文件头签名，测试将归档类型视为可上传的场景。",
        applicable_when=["magic_bytes_check", "magic_and_ext_check"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"PK\x03\x04", "魔术字节：PK\\x03\\x04"),
        example="PK\\x03\\x04{PAYLOAD}",
        risk_note="不生成压缩包结构；仅魔术字节匹配不代表归档合法。",
    ),
    make_transform(
        id="magic_zero_width",
        name="零宽字符前缀",
        category=CATEGORY,
        description="在内容前插入 UTF-8 零宽字符 U+200B；用于观察过滤器是否先做 Unicode 归一化。",
        applicable_when=["filename_sanitized", "waf_regex_content", "magic_bytes_check"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"\xe2\x80\x8b", "零宽字符：U+200B（不属于经典魔数，仅测试归一化差异）"),
        example="\\xE2\\x80\\x8B{PAYLOAD}",
        risk_note="零宽字符可能破坏文件格式；不是可靠绕过。",
    ),
    make_transform(
        id="magic_case_variant",
        name="魔数大小写变体（gif89a）",
        category=CATEGORY,
        description="将 GIF 魔数改为小写 gif89a，观察大小写敏感比较与解析器真实要求。",
        applicable_when=["magic_bytes_check", "waf_regex_content"],
        parser_scope=ALL_PARSERS,
        fn=_magic(b"gif89a", "魔术字节大小写变体：gif89a（真实 GIF 解析器通常要求 GIF89a）"),
        example="gif89a{PAYLOAD}",
        risk_note="很多解析器区分大小写，小写魔数通常无法作为合法 GIF。",
    ),
]
