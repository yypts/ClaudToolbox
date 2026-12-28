"""Build ``.htaccess`` text skeletons from user-selected directives.

The generator is deliberately string-only: nothing is executed, uploaded or
written by this module.  The UI may later apply the text to the central content
template or save it through the explicit export dialog.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .spec import HtaccessSpec

DEFAULT_HANDLER = "application/x-httpd-php"
_PLACEHOLDER_EXT = "{EXT}"
_PLACEHOLDER_HANDLER = "{HANDLER}"
_PLACEHOLDER_TARGET = "{TARGET_PATH}"
_HEADER = (
    "# upload-tui .htaccess skeleton (authorized testing only)\n"
    "# Review placeholders and target rules before use."
)


@dataclass(frozen=True)
class HtaccessResult:
    """Generated .htaccess skeleton plus review notes."""

    filename: str
    content: str
    spec: HtaccessSpec
    risk_note: str
    selected: tuple[str, ...]

    @property
    def has_content(self) -> bool:
        return bool(self.content.strip())


def normalize_extension_tokens(value: str) -> list[str]:
    """Normalize ``.jpg .png`` / ``jpg,png`` into ``['jpg', 'png']``.

    An empty input becomes the visible ``{EXT}`` placeholder.
    """
    raw = (value or "").strip()
    if not raw:
        return [_PLACEHOLDER_EXT]
    tokens = []
    for part in re.split(r"[\s,]+", raw):
        token = part.lstrip(".")
        if token:
            tokens.append(token)
    return tokens or [_PLACEHOLDER_EXT]


def _filesmatch_pattern(tokens: list[str]) -> str:
    return r"\.(" + "|".join(tokens) + r")$"


class HtaccessGenerator:
    """Pure generator for a small, reviewable set of Apache directives."""

    filename = ".htaccess"

    def generate(self, spec: HtaccessSpec | None = None) -> HtaccessResult:
        spec = spec or HtaccessSpec()
        tokens = normalize_extension_tokens(spec.extension)
        suffix = " ".join(f".{token}" for token in tokens)
        handler = spec.handler.strip() or _PLACEHOLDER_HANDLER
        target_path = spec.target_path.strip() or _PLACEHOLDER_TARGET
        blocks: list[str] = []
        selected: list[str] = []

        if spec.header_comment:
            blocks.append(_HEADER)

        mime_lines: list[str] = []
        if spec.add_type:
            mime_lines.append(f"AddType {handler} {suffix}")
            selected.append("AddType")
        if spec.add_handler:
            mime_lines.append(f"AddHandler {handler} {suffix}")
            selected.append("AddHandler")
        if mime_lines:
            if spec.use_ifmodule:
                wrapped = "\n".join(f"  {line}" for line in mime_lines)
                blocks.append(f"<IfModule mod_mime.c>\n{wrapped}\n</IfModule>")
            else:
                blocks.append("\n".join(mime_lines))

        if spec.set_handler:
            selected.append("SetHandler")
            if spec.set_handler_filesmatch:
                pattern = _filesmatch_pattern(tokens)
                blocks.append(
                    f'<FilesMatch "{pattern}">\n'
                    f"  SetHandler {handler}\n"
                    "</FilesMatch>"
                )
            else:
                blocks.append(f"SetHandler {handler}")

        if spec.auto_prepend:
            blocks.append(f"php_value auto_prepend_file {target_path}")
            selected.append("auto_prepend_file")

        risk = (
            "仅在允许读取上传目录 .htaccess 的 Apache 目标上参考；通常需要 "
            "AllowOverride FileInfo/Options（或 All）且目录允许覆盖。"
            "AddType/AddHandler 依赖 mod_mime；SetHandler 影响匹配文件；"
            "php_value auto_prepend_file 依赖 mod_php 或允许该指令的 SAPI。"
            "这是文本骨架，不保证生效，也不会自动上传或执行。"
        )
        if not selected:
            risk = "未选择任何指令；当前只会输出注释或空文本。" + risk

        return HtaccessResult(
            filename=self.filename,
            content="\n\n".join(blocks),
            spec=spec,
            risk_note=risk,
            selected=tuple(selected),
        )
