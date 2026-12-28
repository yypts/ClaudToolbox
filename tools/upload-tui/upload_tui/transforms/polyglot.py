"""D · Image-polyglot and second-render skeleton transforms.

These transforms only place a header skeleton and a ``{PAYLOAD}`` marker.
They never embed a runnable payload, create real image data, or read files.
"""

from __future__ import annotations

from dataclasses import replace

from ..core.model import UploadPayload, UploadTransform
from ..core.utils import append_notes
from .base import ALL_PARSERS, make_transform

CATEGORY = "polyglot"


def _polyglot(content: str, magic: bytes | None, note: str):
    def apply(payload: UploadPayload) -> UploadPayload:
        changes = {
            "content_template": content,
            "notes": append_notes(payload.notes, note),
        }
        if magic is not None:
            changes["magic_prefix"] = magic
        return replace(payload, **changes)

    return apply


TRANSFORMS: list[UploadTransform] = [
    make_transform(
        id="polyglot_gif_short_tag",
        name="GIF + PHP 短标签骨架",
        category=CATEGORY,
        description="GIF89a 后接 <?={PAYLOAD}?> 占位骨架；用于理解图片头 + 短标签的复合结构。",
        applicable_when=["ext_whitelist_image", "magic_and_ext_check", "waf_regex_content"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot("<?={PAYLOAD}?>", b"GIF89a", "图片马骨架：GIF89a + PHP 短标签占位"),
        example="GIF89a<?={PAYLOAD}?>",
        risk_note="短标签需 short_open_tag 或等价配置；不生成完整可用文件。",
    ),
    make_transform(
        id="polyglot_gif_comment",
        name="GIF + 注释位注入骨架",
        category=CATEGORY,
        description="使用 /*{PAYLOAD}*/ 标记 GIF 表示中的注释/附带数据位置。",
        applicable_when=["ext_whitelist_image", "magic_and_ext_check", "image_rerender"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot("/*{PAYLOAD}*/", b"GIF89a", "图片马骨架：GIF89a + 注释位占位"),
        example="GIF89a/*{PAYLOAD}*/",
        risk_note="实际是否保留注释/附加块取决于解析器；本工具不生成真实 GIF 字节。",
    ),
    make_transform(
        id="polyglot_jpeg_exif",
        name="JPEG + EXIF Comment 骨架",
        category=CATEGORY,
        description="JPEG 魔术字节 + EXIF Comment 标记，展示元数据字段的嵌入位置。",
        applicable_when=["ext_whitelist_image", "magic_and_ext_check", "image_rerender"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot(
            "[JPEG EXIF Comment]\n{PAYLOAD}\n[/JPEG EXIF Comment]",
            b"\xff\xd8\xff\xe0",
            "图片马骨架：JPEG 头 + EXIF Comment 占位",
        ),
        example="\\xFF\\xD8\\xFF\\xE0[EXIF Comment]{PAYLOAD}[/EXIF Comment]",
        risk_note="需在授权环境用真实 JPEG 的 EXIF 字段替换骨架；二次渲染或元数据清理会移除内容。",
    ),
    make_transform(
        id="polyglot_png_text",
        name="PNG + tEXt chunk 骨架",
        category=CATEGORY,
        description="PNG 魔数 + tEXt 文本块标记，用于对比 PNG 元数据与真实图像解析。",
        applicable_when=["ext_whitelist_image", "magic_and_ext_check", "image_rerender"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot(
            "[PNG tEXt chunk]\n{PAYLOAD}\n[/PNG tEXt chunk]",
            b"\x89PNG\r\n\x1a\n",
            "图片马骨架：PNG 头 + tEXt chunk 占位",
        ),
        example="\\x89PNG\\r\\n\\x1a\\n[tEXt chunk]{PAYLOAD}[/tEXt chunk]",
        risk_note="tEXt 块需要正确的长度与 CRC；真实拼接需在授权环境完成。",
    ),
    make_transform(
        id="polyglot_png_lsb",
        name="PNG 像素 LSB 注入骨架",
        category=CATEGORY,
        description="以 PNG 头 + [PNG pixel LSB carrier] 标记像素低位承载位置；仅生成骨架。",
        applicable_when=["image_rerender", "ext_whitelist_image"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot(
            "[PNG pixel LSB carrier]\n{PAYLOAD}\n[/PNG pixel LSB carrier]",
            b"\x89PNG\r\n\x1a\n",
            "图片马骨架：PNG 像素 LSB 承载位占位（不生成像素数据）",
        ),
        example="PNG header + [PNG pixel LSB carrier]{PAYLOAD}",
        risk_note="需要图像处理工具在授权环境写入；二次渲染/LSB 清除可能破坏承载数据。",
    ),
    make_transform(
        id="polyglot_rerender_preserve",
        name="二次渲染保留骨架",
        category=CATEGORY,
        description="用 [/SECOND_RENDER_KEEP] 标记假设在二次渲染后仍应保留的区域；仅作讨论骨架。",
        applicable_when=["image_rerender", "ext_whitelist_image"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot(
            "[SECOND_RENDER_KEEP]\n{PAYLOAD}\n[/SECOND_RENDER_KEEP]",
            None,
            "二次渲染假设：需实际渲染/压缩后人工验证保留位置",
        ),
        example="[SECOND_RENDER_KEEP]{PAYLOAD}[/SECOND_RENDER_KEEP]",
        risk_note="没有真实渲染环境无法判定是否保留；不得把此骨架当作已验证结论。",
    ),
    make_transform(
        id="polyglot_svg_script",
        name="SVG 内嵌脚本骨架",
        category=CATEGORY,
        description="生成 <svg> 文本骨架，占位符 {PAYLOAD} 保持未替换；用于 SVG 直接上传场景的差异提示。",
        applicable_when=["ext_whitelist_image", "image_rerender", "nosniff_enabled", "content_type_only"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot(
            '<svg xmlns="http://www.w3.org/2000/svg">{PAYLOAD}</svg>',
            None,
            "SVG 内嵌骨架：{PAYLOAD} 由使用者在授权环境替换",
        ),
        example='<svg xmlns="http://www.w3.org/2000/svg">{PAYLOAD}</svg>',
        risk_note="SVG 可能被当作图片或文档处理；是否执行取决于浏览器/服务端策略与 Content-Disposition。",
    ),
    make_transform(
        id="polyglot_html_disguise",
        name="图片头 + HTML 标签骨架",
        category=CATEGORY,
        description="JPEG 魔术字节与 <html> 外壳并存，用于观察浏览器内容嗅探与图片处理器差异。",
        applicable_when=["nosniff_enabled", "image_rerender", "ext_whitelist_image"],
        parser_scope=ALL_PARSERS,
        fn=_polyglot(
            "<html><body><script>/*{PAYLOAD}*/</script></body></html>",
            b"\xff\xd8\xff\xe0",
            "混合骨架：JPEG 头 + HTML 标签；仅作嗅探差异提示",
        ),
        example="JPEG header + <html>...</html>",
        risk_note="启用 X-Content-Type-Options: nosniff 时浏览器不会把该响应按 HTML 嗅探；不保证被执行。",
    ),
]
