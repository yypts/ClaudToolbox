"""Protocol and carrier presets (>= 20)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProtocolPreset:
    id: str
    name: str
    skeleton: str
    description: str
    note: str
    legacy_only: bool = False
    browser_scope: tuple[str, ...] = ()

    def applies_to_browser(self, browser_id: str) -> bool:
        if self.legacy_only:
            return browser_id == "ie"
        return not self.browser_scope or browser_id in self.browser_scope

    def searchable_text(self) -> str:
        return " ".join(
            (
                self.id,
                self.name,
                self.skeleton,
                self.description,
                self.note,
                "protocol",
                "协议",
            )
        )


def load_protocols() -> list[ProtocolPreset]:
    return [
        ProtocolPreset(
            "javascript",
            "javascript:",
            "javascript:{JSCode}",
            "通用 javascript: 协议载体。",
            "CSP script-src、sandbox、用户手势与浏览器策略都可阻断；仅用户自行替换 {JSCode}。",
        ),
        ProtocolPreset(
            "javascript_variant",
            "javascript: 空白/实体变体",
            "java\tscript:{JSCode}",
            "协议关键字中混入 Tab/换行/实体，例如 java\\nscript:、java\\tscript:、jav&#x09;ascript:。",
            "URL 解析器会去除部分 ASCII 制表/换行；现代 URL 解析与过滤器差异需实测。",
        ),
        ProtocolPreset(
            "data_html",
            "data:text/html",
            "data:text/html,{HTML}",
            "内联 HTML data URI。",
            "顶层 data: 导航通常受限；iframe/对象嵌入另受 sandbox/CSP/源策略影响。",
        ),
        ProtocolPreset(
            "data_html_b64",
            "data:text/html;base64",
            "data:text/html;base64,{B64}",
            "Base64 形式的 HTML data URI。",
            "顶层导航同样受限；Base64 只改变表示，不改变协议策略。",
        ),
        ProtocolPreset(
            "data_svg",
            "data:image/svg+xml",
            "data:image/svg+xml,{SVG}",
            "内联 SVG data URI，常用于图片上传/嵌入场景。",
            "需目标允许 SVG；图片上下文通常禁用脚本，嵌入/导航场景需单独验证。",
        ),
        ProtocolPreset(
            "data_svg_b64",
            "data:image/svg+xml;base64",
            "data:image/svg+xml;base64,{B64}",
            "Base64 形式的 SVG data URI。",
            "同 data:image/svg+xml；{B64} 由用户提供，工具不自动填充。",
        ),
        ProtocolPreset(
            "vbscript",
            "vbscript:（旧 IE）",
            "vbscript:{JSCode}",
            "历史 VBScript 协议载体。",
            "仅旧 IE/Trident 知识提示；现代浏览器不支持，不生成完整利用链。",
            legacy_only=True,
        ),
        ProtocolPreset(
            "livescript",
            "livescript:（旧）",
            "livescript:{JSCode}",
            "历史协议别名。",
            "仅历史资料对照，现代浏览器无此行为。",
            legacy_only=True,
        ),
        ProtocolPreset(
            "mocha",
            "mocha:（旧）",
            "mocha:{JSCode}",
            "历史协议别名。",
            "仅历史资料对照，现代浏览器无此行为。",
            legacy_only=True,
        ),
        ProtocolPreset(
            "blob",
            "blob:",
            "blob:{URL}",
            "Blob URL 载体。",
            "需要先在同源上下文构造 Blob；仅在目标已能创建 Blob URL 时才有意义。",
        ),
        ProtocolPreset(
            "filesystem",
            "filesystem:",
            "filesystem:{URL}",
            "历史 FileSystem API URL 载体。",
            "已废弃/支持有限；仅作历史解析知识提示。",
        ),
        ProtocolPreset(
            "view_source",
            "view-source:",
            "view-source:{URL}",
            "查看源码协议。",
            "部分浏览器限制从页面导航到 view-source；不提供完整链。",
        ),
        ProtocolPreset(
            "about",
            "about:",
            "about:{PAGE}",
            "about: 内置页面（如 about:blank）。",
            "用于创建空源/继承源上下文，本身不执行。",
        ),
        ProtocolPreset(
            "jar",
            "jar:",
            "jar:{URL}",
            "历史 jar: 协议。",
            "现代浏览器基本不支持；仅历史资料。",
        ),
        ProtocolPreset(
            "resource",
            "resource:",
            "resource:{URL}",
            "历史 resource: 协议。",
            "旧 IE 知识提示；现代浏览器不支持。",
        ),
        ProtocolPreset(
            "file",
            "file:",
            "file://{PATH}",
            "本地文件场景协议。",
            "浏览器对 file: 有严格源隔离；仅本地/授权测试知识提示。",
        ),
        ProtocolPreset(
            "scheme_relative",
            "协议相对 //",
            "//{HOST}/{PATH}",
            "继承当前页面协议的相对 URL。",
            "结果协议取决于当前页面；Host 与路径由用户提供，不自动替换。",
        ),
        ProtocolPreset(
            "scheme_relative_js",
            "协议相对 + javascript:",
            "//{HOST}@javascript:{JSCode}",
            "利用 URL 中 userinfo/协议位置的解析差异。",
            "现代 URL 解析器通常不会把其视为 javascript:；仅解析差异知识提示。",
        ),
        ProtocolPreset(
            "srcdoc",
            "iframe srcdoc",
            '<iframe srcdoc="{HTML}"></iframe>',
            "把 HTML 片段作为嵌套文档载体。",
            "父文档先解析属性，srcdoc 再按 HTML 解析；sandbox 无 allow-scripts 不执行。",
        ),
        ProtocolPreset(
            "formaction",
            "formaction",
            '<form><button formaction="javascript:{JSCode}">x</button></form>',
            "按钮 formaction 协议载体。",
            "需要激活/提交；现代浏览器与 CSP 可限制。",
        ),
        ProtocolPreset(
            "xlink_href",
            "SVG xlink:href",
            '<svg><a xlink:href="javascript:{JSCode}"><text>x</text></a></svg>',
            "SVG a 元素的 xlink:href 载体。",
            "SVG 命名空间/xlink 支持与 CSP 影响可达性。",
        ),
        ProtocolPreset(
            "form_action",
            "form action",
            '<form action="javascript:{JSCode}"><input type=submit></form>',
            "表单 action 协议载体。",
            "需要提交；现代浏览器/CSP 可能限制 javascript: 表单目标。",
        ),
        ProtocolPreset(
            "script_src",
            "script src",
            '<script src="javascript:{JSCode}"></script>',
            "script src 协议载体（视标签支持）。",
            "现代浏览器通常不会把 javascript: 当外部脚本加载；仅历史/差异提示。",
        ),
        ProtocolPreset(
            "data_text",
            "data:text/plain",
            "data:text/plain,{HTML}",
            "纯文本 data URI 对照载体。",
            "text/plain 通常不按 HTML 解析；用于对照 Content-Type 与 sniffing 差异。",
        ),
        ProtocolPreset(
            "data_utf16",
            "data: 指定 charset",
            "data:text/html;charset=UTF-16LE;base64,{B64}",
            "带 charset 参数的 data URI 骨架。",
            "字符集参数与 BOM 的优先级依浏览器/版本；仅知识骨架，需用户自行提供 {B64}。",
        ),
    ]


__all__ = ["ProtocolPreset", "load_protocols"]
