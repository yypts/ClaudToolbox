"""Safari / WebKit parser profile."""

from __future__ import annotations

from .base import BrowserProfile


class SafariProfile(BrowserProfile):
    id = "safari"
    name = "Safari / WebKit"
    engine = "WebKit"
    short_summary = "WebKit 解析器；javascript:/data: 与 srcdoc/sandbox 行为受内容拦截器与策略影响。"
    parser_notes = (
        "WebKit HTML5 解析器：与 Blink 同源但版本节奏不同；对 <noscript>、SVG/MathML、"
        "<template>、srcdoc 内 base/相对 URL 的处理有自身细节；内容拦截器可改写资源加载。"
    )
    supported_vectors = (
        "javascript: URL（href 中可用，部分标签/上下文受限）",
        "data: URI（顶层导航默认受限；data:image 可展示）",
        "iframe srcdoc（sandbox 与父 CSP 影响）",
        "SVG 命名空间与事件处理器",
        "DOM sink 事件载体与 mXSS 结构",
    )
    deprecated_vectors = (
        "vbscript: / livescript:（非 WebKit 向量）",
        "旧版 UTF-7 自动检测（历史）",
        "CSS expression()（非 WebKit 特性）",
    )
    encoding_quirks = (
        "响应头 charset 优先；对 meta charset 的重新解析时机与 Blink 可能有差异。",
        "UTF-7/ISO-8859-1/UTF-16 编码混淆仅作历史知识；现代 WebKit 通常按规范嗅探。",
        "代理项与孤立编码单元在 JS 字符串与 HTML 属性中的替换细节需实测。",
    )
    dom_sink_notes = (
        "innerHTML 的 <script> 不执行；WebKit 对 SVG/MathML 与 mXSS 的树构建细节可能不同于 Blink。",
        "srcdoc 受 sandbox 与父 CSP 影响；WebKit 对 srcdoc 内 base/相对 URL 有历史差异。",
        "内容拦截器与 ITP 可能改变外部资源加载，影响依赖外部载体的路径。",
    )
    javascript_note = "javascript: 在 href 中可用，但在 SVG/object/部分标签及受内容拦截器影响时可能被阻止或改写。"
    data_note = "data: 顶层导航默认被限制（常阻止或下载）；data:image 可显示，data:image/svg+xml 的脚本能力受策略影响。"
    srcdoc_note = "支持 srcdoc；sandbox 无 allow-scripts 不执行；srcdoc 内相对 URL/base 解析与 Blink 存在历史差异。"
    sandbox_note = "sandbox 需 allow-scripts；WebKit 与内容拦截器/sandbox 组合可能有额外限制。"
    base_note = "<base> 影响相对 URL；WebKit 在 srcdoc/iframe 与动态 base 下的行为需按版本验证。"
