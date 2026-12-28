"""Registry for skeleton builders, options, encoding and obfuscation."""

from __future__ import annotations

from dataclasses import dataclass, field

from .builders import BUILDERS
from .encoders import wrap_output, wrap_param
from .image_glue import (
    IMAGE_EMBED_MODES,
    IMAGE_PREFIXES,
    glue_image,
    image_prefix_choices,
    output_filename,
)
from .obfuscators import OBFUSCATIONS, OBFUSCATION_BY_ID
from .spec import CodeSnippet, WebshellSpec


@dataclass(frozen=True)
class LanguageInfo:
    id: str
    label: str
    extension: str
    param_sources: list[str]
    param_encodings: list[str]
    output_encodings: list[str]
    obfuscations: list[str]
    description: str
    prerequisites: list[str]
    default_source: str = "GET"
    supports_func_name: bool = False
    supports_var_name: bool = False


@dataclass(frozen=True)
class ParamSourceInfo:
    id: str
    label: str
    description: str


@dataclass(frozen=True)
class EncodingInfo:
    id: str
    label: str
    description: str


@dataclass
class WebshellResult:
    skeleton: str
    risk_note: str
    output_filename: str
    language: str


PARAM_SOURCES: list[ParamSourceInfo] = [
    ParamSourceInfo("GET", "GET 查询参数", "从查询字符串读取参数；PHP 为 $_GET['…']。"),
    ParamSourceInfo("POST", "POST 表单字段", "从表单正文读取参数；PHP 为 $_POST['…']。"),
    ParamSourceInfo("COOKIE", "Cookie", "从 Cookie 读取参数；PHP 为 $_COOKIE['…']。"),
    ParamSourceInfo("HEADER", "HTTP 头部", "从请求头读取；PHP 为 $_SERVER['HTTP_<NAME>']。"),
    ParamSourceInfo("REQUEST", "REQUEST 合并", "使用 $_REQUEST 合并视图；来源由 PHP 配置决定。"),
    ParamSourceInfo("FILES", "上传临时文件", "读取 $_FILES['…']['tmp_name']；仅示意文件内容来源。"),
    ParamSourceInfo("RAW_BODY", "原始请求体", "使用 php://input 读取原始正文。"),
]
PARAM_SOURCE_BY_ID = {item.id: item for item in PARAM_SOURCES}

ENCODINGS: list[EncodingInfo] = [
    EncodingInfo("none", "无编码（none）", "直接传递参数表达式，不加解码包装。"),
    EncodingInfo("base64", "Base64", "用 base64_decode(...) 包装参数表达式。"),
    EncodingInfo("hex", "Hex", "用 hex2bin(...) 包装参数表达式。"),
    EncodingInfo("gzinflate", "Base64 + gzinflate", "用 gzinflate(base64_decode(...)) 包装参数表达式。"),
    EncodingInfo("rot13", "ROT13", "用 str_rot13(...) 包装参数表达式。"),
    EncodingInfo("xor", "XOR 占位骨架", "用 __XOR_FUNC__(..., '__XOR_KEY__') 包装；两个占位符保持未替换。"),
    EncodingInfo("strrev", "字符串反转", "用 strrev(...) 包装参数表达式。"),
]
ENCODING_BY_ID = {item.id: item for item in ENCODINGS}
OUTPUT_ENCODINGS: list[EncodingInfo] = [
    EncodingInfo("none", "无输出包装（none）", "直接输出调用结果。"),
    EncodingInfo("base64", "Base64 输出", "用 echo base64_encode(...) 包装输出。"),
    EncodingInfo("hex", "Hex 输出", "用 echo bin2hex(...) 包装输出。"),
]
OUTPUT_ENCODING_BY_ID = {item.id: item for item in OUTPUT_ENCODINGS}

ALL_PHP_SOURCES = ["GET", "POST", "COOKIE", "HEADER", "REQUEST", "FILES", "RAW_BODY"]
ALL_PHP_ENCODINGS = ["none", "base64", "hex", "gzinflate", "rot13", "xor", "strrev"]
ALL_OBFUSCATIONS = [item["id"] for item in OBFUSCATIONS]

LANGUAGES: list[LanguageInfo] = [
    LanguageInfo(
        id="php",
        label="PHP",
        extension=".php",
        param_sources=ALL_PHP_SOURCES,
        param_encodings=ALL_PHP_ENCODINGS,
        output_encodings=["none", "base64", "hex"],
        obfuscations=ALL_OBFUSCATIONS,
        description="PHP 骨架：接收参数 → 内部变量 → 函数调用；可叠加语法混淆和图片马拼接。",
        prerequisites=["目标解析器需按 PHP 处理该扩展名（由人工判断）。"],
        supports_func_name=True,
        supports_var_name=True,
    ),
    LanguageInfo(
        id="jsp",
        label="JSP",
        extension=".jsp",
        param_sources=["GET", "POST", "HEADER", "COOKIE", "RAW_BODY"],
        param_encodings=["none"],
        output_encodings=["none"],
        obfuscations=[],
        description="JSP 骨架：request 读取参数，Runtime.getRuntime().exec(__VAR__) 与 BufferedReader 读输出；功能仅为占位结构。",
        prerequisites=["目标需部署 Tomcat/JSP 容器并映射该扩展名。"],
        default_source="GET",
    ),
    LanguageInfo(
        id="asp",
        label="ASP (classic)",
        extension=".asp",
        param_sources=["GET", "POST", "COOKIE", "HEADER", "RAW_BODY"],
        param_encodings=["none"],
        output_encodings=["none"],
        obfuscations=[],
        description="Classic ASP 骨架：Request 读取参数，WScript.Shell.Exec + StdOut.ReadAll 输出结构。",
        prerequisites=["目标需为启用 Classic ASP 的 IIS 环境。"],
    ),
    LanguageInfo(
        id="aspx",
        label="ASP.NET (ASPX)",
        extension=".aspx",
        param_sources=["GET", "POST", "COOKIE", "HEADER", "RAW_BODY"],
        param_encodings=["none"],
        output_encodings=["none"],
        obfuscations=[],
        description="ASPX 骨架：Request 读取参数，Process.Start 与 StandardOutput.ReadToEnd 输出结构。",
        prerequisites=["目标需为启用 ASP.NET 的 IIS 环境；代码页/编译配置由目标决定。"],
    ),
    LanguageInfo(
        id="perl",
        label="Perl",
        extension=".pl",
        param_sources=["GET", "POST", "COOKIE", "HEADER"],
        param_encodings=["none"],
        output_encodings=["none"],
        obfuscations=[],
        description="Perl/CGI 骨架：CGI->param(...) 读取参数，反引号输出结构由占位变量驱动。",
        prerequisites=["目标需配置 CGI/Perl 处理；cgi 模块/权限由目标决定。"],
    ),
    LanguageInfo(
        id="python",
        label="Python",
        extension=".py",
        param_sources=["GET", "POST", "COOKIE", "HEADER"],
        param_encodings=["none"],
        output_encodings=["none"],
        obfuscations=[],
        description="Python WSGI/CGI 参考骨架：cgi.FieldStorage 读取参数，os.popen(...).read() 输出结构。",
        prerequisites=["需要目标框架的 CGI/WSGI 适配；Python 3.13+ 默认不再提供 cgi 模块。"],
    ),
]
LANGUAGE_BY_ID = {item.id: item for item in LANGUAGES}


class WebshellRegistry:
    """Options + extension points loaded from optional webshell.yaml files."""

    def __init__(self) -> None:
        self.languages = LANGUAGE_BY_ID
        self.param_sources = PARAM_SOURCE_BY_ID
        self.encodings = ENCODING_BY_ID
        self.output_encodings = OUTPUT_ENCODING_BY_ID
        self.obfuscations = OBFUSCATION_BY_ID
        self.image_prefixes = IMAGE_PREFIXES
        self.image_embed_modes = IMAGE_EMBED_MODES
        self.extra_functions: dict[str, list[str]] = {}
        self.snippets: list[CodeSnippet] = []
        self.warnings: list[str] = []

    # ------------------------------------------------------------- options
    def language_options(self) -> list[tuple[str, str]]:
        return [(item.label, item.id) for item in LANGUAGES]

    def source_options(self, language: str) -> list[tuple[str, str]]:
        info = self.get_language(language)
        return [
            (self.param_sources[source].label if source in self.param_sources else source, source)
            for source in info.param_sources
        ]

    def param_encoding_options(self, language: str) -> list[tuple[str, str]]:
        info = self.get_language(language)
        return [
            (self.encodings[value].label if value in self.encodings else value, value)
            for value in info.param_encodings
        ]

    def output_encoding_options(self, language: str) -> list[tuple[str, str]]:
        info = self.get_language(language)
        return [
            (self.output_encodings[value].label if value in self.output_encodings else value, value)
            for value in info.output_encodings
        ]

    def obfuscation_options(self, language: str) -> list[tuple[dict[str, str], bool]]:
        info = self.get_language(language)
        supported = set(info.obfuscations)
        return [(item, item["id"] in supported) for item in OBFUSCATIONS]

    def image_prefix_options(self) -> list[tuple[str, str]]:
        return image_prefix_choices()

    def image_embed_options(self) -> list[tuple[str, str]]:
        # Select expects (label, value); constants are (value, label).
        return [(label, value) for value, label in IMAGE_EMBED_MODES]

    def image_output_choices(self) -> list[tuple[str, str]]:
        return [(".jpg", "jpg"), (".png", "png"), (".gif", "gif"), (".bmp", "bmp")]

    def get_language(self, language: str) -> LanguageInfo:
        return self.languages.get(language, self.languages["php"])

    def functions_for(self, language: str) -> list[str]:
        builtin = ["system", "exec", "shell_exec", "passthru", "popen"] if language == "php" else []
        return builtin + [name for name in self.extra_functions.get(language, []) if name not in builtin]

    # ------------------------------------------------------------- generate
    def generate(self, spec: WebshellSpec) -> WebshellResult:
        language = spec.language if spec.language in BUILDERS else "php"
        if language != spec.language:
            spec = WebshellSpec(**{**spec.__dict__, "language": language})
        builder = BUILDERS[language]
        code = builder(spec)
        skeleton = glue_image(spec, code)
        risks = [
            "骨架需在授权环境自行替换；生成器不会自动写盘，导出需在对话框确认。"
        ]
        if spec.image_enabled:
            risks.append("需用真实图片替换 {IMAGE_BYTES} 后拼接。")
        if "base64_eval" in spec.obfuscation and language == "php":
            risks.append("需在授权环境自行生成并替换 __B64_CODE__。")
        if language == "python":
            risks.append("依赖 cgi 模块/WSGI 适配；Python 3.13+ 默认不含 cgi。")
        if language in {"jsp", "asp", "aspx", "perl"}:
            risks.append("执行型骨架仅在授权测试环境由人工替换占位符并验证。")
        if language != "php" and language in {"jsp", "asp", "aspx", "perl", "python"}:
            risks.append("语言专属执行 API 为公开骨架示例，不代表目标已部署对应运行时。")
        output_name = output_filename(spec) if spec.image_enabled else ""
        return WebshellResult(
            skeleton=skeleton,
            risk_note=" ".join(risks),
            output_filename=output_name,
            language=language,
        )

    def add_extra_functions(self, language: str, names: list[str]) -> None:
        if language not in self.languages:
            self.warnings.append(f"webshell.yaml: 未知语言 {language} 的扩展函数已跳过")
            return
        current = self.extra_functions.setdefault(language, [])
        for name in names:
            if name and name not in current:
                current.append(name)

    def add_snippet(self, snippet: CodeSnippet) -> None:
        if not snippet.id:
            snippet.id = f"custom_{len(self.snippets) + 1}"
        self.snippets.append(snippet)


__all__ = [
    "CodeSnippet",
    "ENCODINGS",
    "ENCODING_BY_ID",
    "LANGUAGES",
    "LANGUAGE_BY_ID",
    "OBFUSCATIONS",
    "OUTPUT_ENCODINGS",
    "PARAM_SOURCES",
    "WebshellRegistry",
    "WebshellResult",
    "WebshellSpec",
    "wrap_output",
    "wrap_param",
]
