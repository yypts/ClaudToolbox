"""Legacy Internet Explorer (Trident) knowledge profile."""

from __future__ import annotations

from .base import BrowserProfile


class LegacyIEProfile(BrowserProfile):
    id = "ie"
    name = "旧 IE（兼容提示）"
    engine = "Trident / MSHTML（历史）"
    short_summary = "仅作历史解析差异知识提示：旧 IE 专属向量不生成完整利用链，现代目标默认不适用。"
    legacy = True
    parser_notes = (
        "Trident/MSHTML 历史解析器；文档模式、X-UA-Compatible、兼容性视图与 IE 版本会改变解析；"
        "现代 Edge 已不再使用该引擎。以下内容仅用于识别遗留系统与阅读历史资料。"
    )
    supported_vectors = (
        "vbscript:（历史，仅知识提示）",
        "livescript: / mocha:（历史，仅知识提示）",
        "CSS expression()（旧文档模式）",
        "<isindex>、<layer>（历史标签，仅知识提示）",
        "UTF-7 自动检测（依赖历史编码设置）",
        "innerHTML 与事件载体（行为随文档模式变化）",
    )
    deprecated_vectors = (
        "现代标准事件与严格模式语义（随文档模式变化）",
        "现代 CSP（旧版支持有限或语义不同）",
        "现代 sandbox/srcdoc 行为（旧版不支持或不完整）",
    )
    encoding_quirks = (
        "响应头缺失时依赖 meta charset、BOM 与自动检测；历史版本可开启 UTF-7 检测。",
        "UTF-16/ISO-8859-1 与文档模式组合可能改变解析路径。",
        "对空字节、控制字符与未闭合实体的容忍度与现代解析器不同。",
    )
    dom_sink_notes = (
        "innerHTML 行为随文档模式与元素类型变化；旧文档模式可能触发历史解析路径。",
        "expression() 只在旧文档模式的 CSS 中具有历史意义，现代浏览器无此行为。",
        "HTML+TIME、behavior 等历史能力仅作知识索引，不生成链。",
    )
    javascript_note = "历史版本可用；对协议中的控制字符、实体与空字节解码更宽松。"
    data_note = "支持有限；顶层导航与对象嵌入行为与现代浏览器不同，仅作历史对照。"
    srcdoc_note = "旧 IE 不支持 iframe srcdoc/sandbox；现代兼容提示不适用于它的解析路径。"
    sandbox_note = "无现代 sandbox 语义；不要用现代 Chromium 行为推断旧 IE。"
    base_note = "<base> 影响相对 URL；动态插入与文档模式下的刷新行为与现代浏览器不同。"
