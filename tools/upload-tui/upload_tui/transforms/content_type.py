"""B · Content-Type variants and header-shape skeletons."""

from __future__ import annotations

from dataclasses import replace
from typing import Callable

from ..core.model import UploadPayload, UploadTransform
from .base import ALL_PARSERS, make_transform

CATEGORY = "content_type"

_DUAL_PART_TEMPLATE = """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: multipart/form-data; boundary={BOUNDARY}

--{BOUNDARY}
Content-Disposition: form-data; name="file"; filename="{FILENAME}"
Content-Type: image/jpeg

{MAGIC}{CONTENT_TEMPLATE}
--{BOUNDARY}
Content-Disposition: form-data; name="meta"
Content-Type: application/x-httpd-php

{PAYLOAD}
--{BOUNDARY}--"""

_NO_CONTENT_TYPE_TEMPLATE = """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: multipart/form-data; boundary={BOUNDARY}

--{BOUNDARY}
Content-Disposition: form-data; name="file"; filename="{FILENAME}"

{MAGIC}{CONTENT_TEMPLATE}
--{BOUNDARY}--"""

_DUPLICATE_HEADER_TEMPLATE = """POST {TARGET_PATH} HTTP/1.1
Host: {TARGET_HOST}
Content-Type: image/jpeg
Content-Type: application/x-httpd-php

{MAGIC}{CONTENT_TEMPLATE}"""


def _set_content_type(value: str) -> Callable[[UploadPayload], UploadPayload]:
    def apply(payload: UploadPayload) -> UploadPayload:
        return replace(payload, content_type=value)

    return apply


def _dual_part(payload: UploadPayload) -> UploadPayload:
    return replace(
        payload,
        content_type="multipart/form-data; boundary={BOUNDARY}",
        request_template=_DUAL_PART_TEMPLATE,
        notes=payload.notes
        + (" · " if payload.notes else "")
        + "双 part 骨架：一个 part 声明 image/jpeg，另一个声明 application/x-httpd-php",
    )


def _omit(payload: UploadPayload) -> UploadPayload:
    return replace(
        payload,
        content_type="",
        request_template=_NO_CONTENT_TYPE_TEMPLATE,
        notes=payload.notes
        + (" · " if payload.notes else "")
        + "请求骨架省略 part 的 Content-Type，观察解析器默认类型",
    )


def _duplicate(payload: UploadPayload) -> UploadPayload:
    return replace(
        payload,
        request_template=_DUPLICATE_HEADER_TEMPLATE,
        notes=payload.notes
        + (" · " if payload.notes else "")
        + "同一请求中出现两个 Content-Type 头，观察解析器取首个或末个",
    )


TRANSFORMS: list[UploadTransform] = [
    make_transform(
        id="ct_image_jpeg",
        name="Content-Type: image/jpeg",
        category=CATEGORY,
        description="把上传 part 的类型声明伪装成 JPEG；只在目标仅信任 Content-Type 时有比较价值。",
        applicable_when=["content_type_only", "ext_whitelist_image", "magic_bytes_check"],
        parser_scope=ALL_PARSERS,
        fn=_set_content_type("image/jpeg"),
        example="Content-Type: image/jpeg",
        risk_note="服务端若同时校验内容/魔术字节，此技术单独无效。",
    ),
    make_transform(
        id="ct_image_png",
        name="Content-Type: image/png",
        category=CATEGORY,
        description="将 Content-Type 声明为 PNG，配合 PNG 魔术字节或 SVG 场景做对照。",
        applicable_when=["content_type_only", "ext_whitelist_image"],
        parser_scope=ALL_PARSERS,
        fn=_set_content_type("image/png"),
        example="Content-Type: image/png",
        risk_note="仅改变声明；不生成真实 PNG 数据。",
    ),
    make_transform(
        id="ct_image_gif",
        name="Content-Type: image/gif",
        category=CATEGORY,
        description="将 Content-Type 声明为 GIF，配合 GIF89a 头部或图片马骨架使用。",
        applicable_when=["content_type_only", "ext_whitelist_image", "magic_bytes_check"],
        parser_scope=ALL_PARSERS,
        fn=_set_content_type("image/gif"),
        example="Content-Type: image/gif",
        risk_note="仅改变声明；不保证解析器采用该类型。",
    ),
    make_transform(
        id="ct_octet_stream",
        name="Content-Type: application/octet-stream",
        category=CATEGORY,
        description="使用通用二进制类型；部分白名单或中间层会直接放行 octet-stream。",
        applicable_when=["content_type_only", "filename_sanitized"],
        parser_scope=ALL_PARSERS,
        fn=_set_content_type("application/octet-stream"),
        example="Content-Type: application/octet-stream",
        risk_note="是否放行取决于策略；现代组件通常仍检查扩展名或魔术字节。",
    ),
    make_transform(
        id="ct_multipart_dual_type",
        name="multipart 内嵌双类型",
        category=CATEGORY,
        description="生成双 part 请求骨架：图片 part 与另行声明 PHP 的 part 并存，用于理解逐 part 解析差异。",
        applicable_when=["content_type_only", "waf_regex_content", "magic_bytes_check"],
        parser_scope=ALL_PARSERS,
        fn=_dual_part,
        example="两个 part 分别声明 image/jpeg 与 application/x-httpd-php",
        risk_note="请求骨架不发送；解析器是否读取非文件 part 取决于应用实现。",
    ),
    make_transform(
        id="ct_case_space",
        name="Content-Type 大小写/空白变体",
        category=CATEGORY,
        description="使用 'Image/JPEG  '（大小写混合 + 尾随空白），观察过滤器是否规范化后再比较。",
        applicable_when=["content_type_only", "waf_regex_content", "filename_sanitized"],
        parser_scope=ALL_PARSERS,
        fn=_set_content_type("Image/JPEG  "),
        example="Content-Type: Image/JPEG  ",
        risk_note="尾随空白与大小写敏感性因实现而异；不要假定通用绕过。",
    ),
    make_transform(
        id="ct_omit",
        name="省略 Content-Type",
        category=CATEGORY,
        description="请求 part 不声明 Content-Type，观察服务端默认值/嗅探行为；不会自动发送。",
        applicable_when=["content_type_only", "filename_sanitized", "length_limit"],
        parser_scope=ALL_PARSERS,
        fn=_omit,
        example="part 中不出现 Content-Type 头",
        risk_note="省略后多数应用会回退到 octet-stream 或拒绝；仅作差异探测。",
    ),
    make_transform(
        id="ct_duplicate_header",
        name="重复 Content-Type 头",
        category=CATEGORY,
        description="在同一个请求中放两个 Content-Type 头，用于比较各层取首个还是末个值。",
        applicable_when=["content_type_only", "waf_regex_content"],
        parser_scope=ALL_PARSERS,
        fn=_duplicate,
        example="Content-Type: image/jpeg + Content-Type: application/x-httpd-php",
        risk_note="HTTP 请求走私/头歧义只是假设；实际代理与服务器可能直接拒绝。",
    ),
]
