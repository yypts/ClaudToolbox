"""Microsoft Edge (Chromium) parser profile."""

from __future__ import annotations

from .base import BrowserProfile


class EdgeProfile(BrowserProfile):
    id = "edge"
    name = "Edge（Chromium）"
    engine = "Blink (Chromium)"
    short_summary = "解析行为基本跟随 Chrome；企业策略、SmartScreen 与 IE 模式会改变实际可达性。"
    parser_notes = (
        "现代 Edge 使用 Blink HTML5 解析器，标签/属性/实体/命名空间规则与 Chrome 基本一致；"
        "IE 模式与旧版 EdgeHTML 的解析差异只影响显式切换兼容模式的场景。"
    )
    supported_vectors = (
        "javascript: URL（受企业策略与 CSP 附加限制）",
        "data: URI（顶层导航受限，SmartScreen 可能拦截）",
        "iframe srcdoc（sandbox 与父 CSP 生效）",
        "SVG / MathML 与事件处理器",
        "DOM sink 事件载体与 mXSS 结构",
    )
    deprecated_vectors = (
        "旧 EdgeHTML 专有行为（现代 Edge 不再适用）",
        "IE 模式下的 vbscript:/expression()/<isindex>（仅企业兼容模式知识提示）",
        "vbscript: / livescript: / mocha:（现代 Edge 不支持）",
    )
    encoding_quirks = (
        "与 Chromium 相同的 charset 优先级与实体解码规则。",
        "IE 模式可受文档模式/兼容性视图影响字符集嗅探，仅作企业兼容场景提示。",
        "SmartScreen 与应用防护可能改变导航与下载，而非 HTML 解析本身。",
    )
    dom_sink_notes = (
        "innerHTML 的 <script> 不执行；与 Chrome 一致。",
        "srcdoc 与 sandbox 遵循 Chromium；企业策略可进一步限制 iframe。",
        "IE 模式下 DOM sink 行为不同，需要单独对照旧 Trident 资料。",
    )
    javascript_note = "与 Chrome 基本一致；企业策略（如阻止 javascript: 导航）和 CSP 可额外阻断。"
    data_note = "与 Chrome 基本一致，顶层 data: 受限；SmartScreen/策略可拦截 data: 导航或下载。"
    srcdoc_note = "支持 srcdoc；sandbox/CSP 与 Chrome 一致；企业策略可能限制 iframe 或脚本执行。"
    sandbox_note = "sandbox 需 allow-scripts；同源+allow-scripts 组合同样削弱隔离。"
    base_note = "首个 <base> 影响相对 URL；与 Chrome 一致，IE 模式另算。"
