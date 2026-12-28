"""Firefox parser profile."""

from __future__ import annotations

from .base import BrowserProfile


class FirefoxProfile(BrowserProfile):
    id = "firefox"
    name = "Firefox"
    engine = "Gecko (HTML5)"
    short_summary = "Gecko 解析器；noscript/iframe 与协议处理同 Chrome 有细节差异，CSP 与用户手势影响明显。"
    parser_notes = (
        "Gecko HTML5 解析器：脚本启用时 <noscript> 内容按原始文本处理，脚本禁用时按标记解析；"
        "重复属性取首个；对实体解码与属性 token 化的边界处理与 Blink 存在历史细节差异。"
    )
    supported_vectors = (
        "javascript: URL（页面内部分属性/导航受限）",
        "data: URI（顶层导航受限；iframe data: 文档受源策略影响）",
        "iframe srcdoc（sandbox 与父 CSP 生效）",
        "SVG / MathML 外来内容与事件处理器",
        "DOM sink 事件载体与 mXSS 结构",
    )
    deprecated_vectors = (
        "vbscript: / livescript:（从未成为现代标准向量）",
        "旧版 UTF-7 编码嗅探（已移除）",
        "CSS expression()（非 Gecko 特性）",
    )
    encoding_quirks = (
        "响应头 charset 优先于 meta；字符集切换（meta 后重新解析）与 Blink 时序可能不同。",
        "实体解码顺序与属性值边界在历史版本存在差异；同名属性/重复属性处理需实测。",
        "UTF-7 仅旧版本或显式设置相关；现代 Firefox 不自动解码 UTF-7。",
        "noscript 的脚本启用/禁用双路径是 mXSS 与过滤差异的常见来源。",
    )
    dom_sink_notes = (
        "innerHTML 的 <script> 不执行；事件处理器与 SVG/MathML 子树行为需结合版本。",
        "srcdoc 沙箱与父 CSP 继承遵循规范，但历史版本对 srcdoc 内相对 URL 与 base 处理有差异。",
        "DOMPurify 版本差异在 Gecko 上可能产生与 Blink 不同的 mXSS 可达性。",
    )
    javascript_note = "页面内 javascript: 在部分属性/导航中受限制，且受 CSP、用户手势与浏览器安全策略影响。"
    data_note = "data: 顶层导航自旧版本起受限（常被阻止）；iframe data: 的源继承与脚本能力与 Chrome 有细节差异。"
    srcdoc_note = "支持 srcdoc；sandbox 无 allow-scripts 不执行；srcdoc 内相对 URL/base 解析在历史版本中存在差异。"
    sandbox_note = "sandbox 需 allow-scripts；allow-same-origin 与 allow-scripts 同时出现会放大逃逸面。"
    base_note = "<base> 影响相对 URL 解析，与 document.write / srcdoc 组合时需按版本验证。"
