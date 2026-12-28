"""CSP, WAF-category, response-header and charset knowledge index."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CspHint:
    name: str
    kind: str
    summary: str
    note: str


@dataclass(frozen=True)
class HeaderHint:
    name: str
    summary: str
    note: str


@dataclass(frozen=True)
class WafCategory:
    name: str
    summary: str
    hint: str


@dataclass(frozen=True)
class CharsetHint:
    name: str
    summary: str
    note: str


def load_csp_hints() -> list[CspHint]:
    rows = [
        ("script-src", "指令", "控制脚本来源；内联脚本/事件处理器需 'unsafe-inline' 或 nonce/hash。", "strict-dynamic 存在时宿主白名单常被忽略，重点是 nonce/hash 传播。"),
        ("unsafe-inline", "关键字", "允许内联脚本与事件处理器；若同时有 nonce/hash 或 strict-dynamic 可能被忽略。", "CSP2+ 中 nonce/hash 存在时 unsafe-inline 失效；'unsafe-inline' 也可能被 strict-dynamic 覆盖。"),
        ("unsafe-eval", "关键字", "允许字符串转代码（eval/Function 等）；缺失时 eval 占位不可用。", "Trusted Types 还可能进一步限制。"),
        ("nonce-*", "nonce 源", "只有带匹配 nonce 的脚本/样式可执行；预测 nonce 不属于本工具能力。", "nonce 隐藏且每次响应变化；本工具不猜测/生成绕过。"),
        ("strict-dynamic", "关键字", "信任带 nonce/hash 的脚本所创建的脚本；宿主白名单可能被忽略。", "关注受信脚本的 DOM sink，而非仅标签。"),
        ("default-src", "回退指令", "未显式声明的资源类型回退到 default-src。", "脚本/连接/图片等是否被覆盖取决于具体指令组合。"),
        ("connect-src", "指令", "限制 fetch/XHR/WebSocket 等连接目标。", "只影响数据外发/连接，不等于脚本执行开关。"),
        ("img-src", "指令", "限制图片加载来源，影响 img onerror 的触发与外部图片。", "data:/blob: 是否允许需看指令。"),
        ("object-src", "指令", "限制 object/embed 等插件/嵌入内容。", "常与 base-uri 一起被建议收紧。"),
        ("base-uri", "指令", "限制 <base> 的 URL；缺失时 base 注入可能改变相对 URL 解析。", "不影响 javascript: 事件属性本身，但影响相对载体目标。"),
        ("report-uri", "指令", "旧报告端点；只上报违规，不阻止执行。", "报告不影响策略执行；仅作索引。"),
        ("frame-ancestors", "指令", "限制谁可嵌入当前页面（防点击劫持/框架嵌入）。", "不能由 meta 下发，仅响应头有效。"),
        ("sandbox", "指令", "给文档施加沙箱限制（类似 iframe sandbox），可限制脚本/表单/同源等。", "需 allow-scripts 才能执行脚本；与 iframe sandbox 叠加。"),
        ("style-src", "指令", "限制样式来源；内联 style 需 unsafe-inline 或 nonce/hash。", "CSS 注入空间受此指令约束。"),
        ("worker-src", "指令", "限制 Worker 脚本来源。", "与 script-src 有回退关系。"),
    ]
    return [CspHint(*row) for row in rows]


def load_waf_categories() -> list[WafCategory]:
    rows = [
        ("正则匹配", "模式匹配请求内容（可能不解析 HTML）。", "大小写、空白替身、实体补零/大小写常改变匹配面；注意 WAF 可能先归一化。"),
        ("关键字黑名单", "匹配 script/on/alert 等关键字。", "改用非关键字载体、命名空间、事件名/JS 编码；同时考虑二次解码后的匹配。"),
        ("标签白名单", "仅允许固定标签集合。", "优先选择允许标签；标签变形/命名空间差异需结合清洗器验证。"),
        ("属性白名单", "仅允许固定属性集合。", "事件属性被移除时转向协议载体、iframe srcdoc、DOM sink 等；本工具只作假设推荐。"),
        ("编码归一化", "匹配前做 URL/HTML 实体/Unicode 归一化。", "判断编码层数；双重编码与跨上下文差异可能失效，需实测。"),
        ("长度限制", "请求体/参数长度上限。", "优先短载体、压缩空白；减少重复包装。"),
        ("频率限制", "按时间窗口限流/拦截。", "本工具不发送请求、不做自动探测；由使用者在授权范围内手动控制节奏。"),
        ("签名匹配", "基于签名/组合特征匹配。", "组合变形（大小写+空白替身+编码）可能绕过单条签名，但可能触发其他规则。"),
    ]
    return [WafCategory(*row) for row in rows]


def load_header_hints() -> list[HeaderHint]:
    return [
        HeaderHint("Content-Type", "声明媒体类型与 charset。", "text/html 才进入 HTML 解析；charset 优先级高于 meta（响应头存在时）。"),
        HeaderHint("X-Content-Type-Options", "nosniff 禁止 MIME sniffing。", "非 HTML/非脚本类型不能靠 sniffing 被当作 HTML/JS；注意 data: 的显式 MIME。"),
        HeaderHint("X-XSS-Protection（旧）", "旧版浏览器 XSS Auditor 开关（历史）。", "现代浏览器已移除；仅历史知识提示，不应依赖。"),
        HeaderHint("Content-Security-Policy", "强制执行 CSP 策略。", "核对 script-src/object-src/base-uri/nonce/strict-dynamic 等指令组合。"),
        HeaderHint("Content-Security-Policy-Report-Only", "仅报告不阻止。", "可用于推测策略，但本工具不发送请求、不做自动探测。"),
        HeaderHint("Cross-Origin-*", "COOP/COEP/CORP 等跨源隔离/资源策略。", "影响窗口引用、跨源加载与嵌入，不等同于 XSS 过滤但会影响可达性。"),
    ]


def load_charset_hints() -> list[CharsetHint]:
    return [
        CharsetHint("UTF-7", "历史编码，部分语法字符可用 +ADw- 等 Base64 段表示。", "现代浏览器通常不自动检测 UTF-7；仅旧 IE/显式 charset 历史场景，不生成完整链。"),
        CharsetHint("UTF-16", "UTF-16LE/BE 字节流，含 NUL/BOM。", "依赖响应 charset/BOM 与浏览器嗅探顺序；预览以可见字节转义展示。"),
        CharsetHint("ISO-8859-1", "单字节西欧编码。", "与非 Latin-1 字符的 UTF-8 字节混淆时可能产生差异；ASCII 字节不变。"),
        CharsetHint("ISO-2022-JP", "带转义序列的日文编码。", "历史字符集切换/转义序列差异；仅知识索引，不生成编码绕过。"),
        CharsetHint("UTF-8 + 实体", "HTML 默认；实体在 tokenizer 阶段解码，先于 DOM。", "过滤器在解码前/后匹配会得到不同结果；注意无分号实体边界。"),
    ]


__all__ = [
    "CspHint",
    "HeaderHint",
    "WafCategory",
    "CharsetHint",
    "load_csp_hints",
    "load_waf_categories",
    "load_header_hints",
    "load_charset_hints",
]
