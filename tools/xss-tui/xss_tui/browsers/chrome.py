"""Chrome / Chromium parser profile."""

from __future__ import annotations

from .base import BrowserProfile


class ChromeProfile(BrowserProfile):
    id = "chrome"
    name = "Chrome / Chromium"
    engine = "Blink (HTML5)"
    short_summary = "现代 HTML5 解析器；协议与 srcdoc 能力较完整，但受 CSP 与 sandbox 强约束。"
    parser_notes = (
        "Blink HTML5 tokenizer/tree builder：属性重复取首个；字符引用在 tokenizer 阶段解码；"
        "脚本启用时 <noscript> 按原始文本解析；SVG/MathML 使用外来内容规则。"
    )
    supported_vectors = (
        "javascript: URL（href/src 等属性，受 CSP 约束）",
        "data: URI（顶层导航受限，iframe/图片受策略约束）",
        "iframe srcdoc（受 sandbox 与父 CSP 影响）",
        "SVG / MathML 外来内容与事件处理器",
        "innerHTML 等 DOM sink（<script> 不执行，事件载体可触发）",
    )
    deprecated_vectors = (
        "vbscript: / livescript: / mocha:（已移除）",
        "CSS expression()（历史 IE，仅知识提示）",
        "<isindex>（已移除）",
        "UTF-7 自动检测（现代版本不再支持）",
    )
    encoding_quirks = (
        "响应头 charset 优先于 meta charset；无声明时按 HTML 规范嗅探并回退 UTF-8。",
        "属性值中缺少分号的数字实体，后跟字母或 = 时可能不还原（历史解析规则）。",
        "UTF-7 仅作为历史知识；现代 Chrome 不会自动把 UTF-7 当作文档编码。",
        "孤立代理项/替换字符会被替换为 U+FFFD，影响关键字匹配。",
    )
    dom_sink_notes = (
        "innerHTML 插入的 <script> 不会执行；事件处理器、svg/math 命名空间与 mXSS 需具体分析。",
        "srcdoc 继承父文档 CSP；sandbox 未给 allow-scripts 时嵌套文档不执行脚本。",
        "DOMPurify 等清洗器的版本差异会改变 mXSS 可达性。",
    )
    javascript_note = "常见 href/src 中允许 javascript:，但 CSP（script-src / nonce / strict-dynamic）与用户手势可阻断。"
    data_note = "data: 顶层导航通常被拦截或转为下载；iframe 内 data: 文档受 sandbox 与源策略限制。"
    srcdoc_note = "支持 srcdoc；无 sandbox=allow-scripts 时不执行嵌套脚本，且受父文档 CSP 继承影响。"
    sandbox_note = "sandbox 需 allow-scripts 才能执行脚本；同源且同时 allow-same-origin + allow-scripts 会削弱隔离。"
    base_note = "首个 <base href> 影响后续相对 URL 解析，可能改变 javascript:/data: 相对载体的最终目标。"
