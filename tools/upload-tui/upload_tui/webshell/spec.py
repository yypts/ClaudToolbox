"""Data model for the webshell *skeleton* generator.

The generator emits templates containing placeholders such as ``__PARAM__``,
``__VAR__``, ``__FUNC__``, ``__XOR_KEY__`` and ``__B64_CODE__``.  It never
fills in real commands, addresses or paths and never writes a file.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class WebshellSpec:
    language: str = "php"                   # php / jsp / asp / aspx / perl / python / generic
    param_name: str = "cmd"                 # 接收命令的参数名，用户自定义
    param_source: str = "GET"               # GET / POST / COOKIE / HEADER / REQUEST / FILES / RAW_BODY
    param_encoding: str = "none"            # none / base64 / hex / gzinflate / rot13 / xor / strrev
    output_encoding: str = "none"           # none / base64 / hex
    var_name: str = "x"                     # 内部变量名，用户自定义（PHP）
    func_name: str = "system"               # PHP: system / exec / shell_exec / passthru / popen
    obfuscation: list[str] = field(default_factory=list)
    image_prefix: bytes = b""               # 可选图片魔术字节前缀
    image_suffix: bytes = b""
    image_embed_mode: str = "end"           # end / exif_comment / png_text / gif_comment
    notes: str = ""
    # UI/glue options not part of the core spec but needed to describe the
    # synthetic image-ma output without touching real image files.
    image_enabled: bool = False
    image_output_ext: str = "jpg"
    image_double_ext: bool = False


@dataclass
class CodeSnippet:
    language: str
    skeleton: str                           # 保持未替换的占位骨架
    description: str
    prerequisites: list[str]
    risk_note: str
    id: str = ""
    name: str = ""
