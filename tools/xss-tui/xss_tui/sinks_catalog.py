"""DOM sink, DOM clobbering and framework raw-sink knowledge index."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SinkEntry:
    name: str
    category: str
    risk: str
    note: str


@dataclass(frozen=True)
class HintEntry:
    name: str
    note: str


CATEGORY_LABELS: dict[str, str] = {
    "html": "HTML sink",
    "js": "JS 执行 sink",
    "url": "URL sink",
    "framework": "框架特定提示",
}

CATEGORY_ORDER: tuple[str, ...] = ("html", "js", "url", "framework")


def load_sinks() -> list[SinkEntry]:
    return [
        SinkEntry("innerHTML", "html", "HTML 注入", "赋值的 <script> 通常不执行；事件载体/mXSS 依解析器。"),
        SinkEntry("outerHTML", "html", "HTML 注入", "会替换目标元素；脚本执行同样受解析路径限制。"),
        SinkEntry("insertAdjacentHTML", "html", "HTML 注入", "按位置解析 HTML 片段；注意插入点上下文。"),
        SinkEntry("document.write", "html", "HTML 注入", "文档解析期写入会参与 HTML 解析；异步调用可能重写文档。"),
        SinkEntry("document.writeln", "html", "HTML 注入", "同 document.write，追加换行。"),
        SinkEntry("Range.createContextualFragment", "html", "HTML 注入", "按 Range 上下文解析片段；上下文元素决定解析模式。"),
        SinkEntry("jQuery.html", "html", "HTML 注入", "终止性 XSS sink；jQuery 版本影响清洗/解析行为。"),
        SinkEntry("jQuery.append", "html", "HTML 注入", "可接受 HTML 字符串；并非所有重载都按 HTML 解析。"),
        SinkEntry("jQuery.prepend", "html", "HTML 注入", "同 append，插入到前置位置。"),
        SinkEntry("jQuery.after", "html", "HTML 注入", "在元素后插入 HTML 片段。"),
        SinkEntry("jQuery.before", "html", "HTML 注入", "在元素前插入 HTML 片段。"),
        SinkEntry("React dangerouslySetInnerHTML", "html", "框架 raw sink", "明确绕过 React 文本转义；内容仍受浏览器解析与 CSP 约束。"),
        SinkEntry("Vue v-html", "html", "框架 raw sink", "跳过 Vue 文本插值转义；组件编译/运行时版本影响清洗。"),
        SinkEntry("Angular [innerHTML]", "html", "框架 raw sink", "Angular 默认做安全清洗；绕过清洗需显式信任，仅作知识提示。"),
        SinkEntry("eval", "js", "JS 执行 sink", "字符串转代码；CSP unsafe-eval、Trusted Types 与运行时策略决定可用性。"),
        SinkEntry("Function 构造函数", "js", "JS 执行 sink", "new Function(...) 属于字符串转代码，受 CSP 与 Trusted Types 约束。"),
        SinkEntry("setTimeout(string)", "js", "JS 执行 sink", "传入字符串时按代码求值；现代 CSP 可限制。"),
        SinkEntry("setInterval(string)", "js", "JS 执行 sink", "同 setTimeout(string)，重复求值。"),
        SinkEntry("setImmediate(Node)", "js", "JS 执行 sink", "Node 环境专有；与浏览器上下文不同，仅作对照。"),
        SinkEntry("execScript（旧 IE）", "js", "JS 执行 sink", "历史 IE API；现代浏览器无此接口。"),
        SinkEntry("location.href", "url", "URL/导航 sink", "javascript:/data: 可达性受浏览器策略、CSP 与用户手势影响。"),
        SinkEntry("location.assign", "url", "URL/导航 sink", "触发导航；javascript: 的上下文限制同 location.href。"),
        SinkEntry("location.replace", "url", "URL/导航 sink", "替换当前历史记录；协议限制同上。"),
        SinkEntry("location.reload（部分）", "url", "URL/导航 sink", "通常无参数；部分旧环境对参数/协议处理不同（历史提示）。"),
        SinkEntry("window.open", "url", "URL/导航 sink", "可打开新窗口/标签；javascript: URL 受弹窗拦截与浏览器策略影响。"),
        SinkEntry("document.location", "url", "URL/导航 sink", "同 location.href，历史兼容对象。"),
        SinkEntry("script.src", "url", "资源加载 sink", "加载外部脚本；javascript: URL 通常不会按外部脚本执行。"),
        SinkEntry("iframe.src", "url", "资源/嵌入 sink", "javascript:/data: iframe 受 sandbox、CSP 与源策略影响。"),
        SinkEntry("iframe.srcdoc", "url", "嵌套文档 sink", "HTML 属性层 + 嵌套 HTML 层双重解析；sandbox 决定脚本执行。"),
        SinkEntry("link.href", "url", "资源加载 sink", "样式表/资源链接；javascript: 作为样式表通常不执行。"),
        SinkEntry("form.action", "url", "表单提交 sink", "提交时导航；现代浏览器/CSP 可限制 javascript: 表单目标。"),
        SinkEntry("object.data", "url", "对象嵌入 sink", "插件/文档嵌入；javascript: data 支持依引擎版本而变。"),
        SinkEntry("embed.src", "url", "对象嵌入 sink", "嵌入资源；协议支持依引擎与提交上下文。"),
        SinkEntry("React dangerouslySetInnerHTML", "framework", "raw HTML sink", "仅当对象包含 __html；内容不经过 React 文本转义。"),
        SinkEntry("React href={\"javascript:...\"}", "framework", "URL 属性 sink", "较新 React 会阻止 javascript: URL 并警告；旧版本行为不同。"),
        SinkEntry("React target=\"_blank\" 缺少 rel", "framework", "反向标签劫持提示", "应配 rel=noopener/noreferrer；本身不是 XSS。"),
        SinkEntry("Vue v-html", "framework", "raw HTML sink", "跳过文本转义；不要对用户输入使用。"),
        SinkEntry("Vue v-bind:href", "framework", "URL 属性 sink", "绑定 javascript: 的可用性受 Vue 版本/浏览器策略影响。"),
        SinkEntry("Angular [innerHTML]", "framework", "框架清洗 sink", "默认经 DomSanitizer 清洗；直接绕过清洗不是常规能力。"),
        SinkEntry("Angular bypassSecurityTrust*", "framework", "显式信任 sink", "bypassSecurityTrustHtml/Script/Url 等会跳过清洗，仅知识提示。"),
        SinkEntry("jQuery .html() / .append()", "framework", "HTML sink", "多为终止性 sink；版本差异影响解析/清洗行为。"),
        SinkEntry("jQuery $() 选择器", "framework", "HTML/选择器 sink", "传入 HTML 字符串时可创建元素；选择器注入不等同于 HTML 注入。"),
    ]


def load_clobbering_hints() -> list[HintEntry]:
    return [
        HintEntry("id/name 属性覆盖全局变量", "命名元素可能通过 window[name] 暴露；是否可覆盖取决于现有全局属性。"),
        HintEntry("<a id=x>", "表单/命名访问可把元素挂到 document/window 的命名属性上（历史行为）。"),
        HintEntry("<form id=x><input name=y>", "form 的命名访问可覆盖 form 属性/方法；仅知识提示。"),
        HintEntry("<img name=x>", "带 name 的元素可能参与 named property 访问。"),
        HintEntry("<body onload>", "body 事件处理器与命名属性/覆盖组合时需注意执行顺序。"),
        HintEntry("document.getElementById 覆盖", "若 DOM clobbering 影响引用变量，可能改变后续 sink 调用目标（需具体代码）。"),
        HintEntry("window.x 覆盖", "同名的命名元素可能遮蔽/影响 window 上的引用（非标准全局属性才可能被覆盖）。"),
        HintEntry("<base> 影响相对 URL", "首个 <base href> 改变相对 URL 解析，可影响资源与导航目标。"),
        HintEntry("多命名元素形成集合", "多个同 name 元素可形成 HTMLCollection，影响依赖 length 或索引的逻辑。"),
    ]


def load_framework_hints() -> list[HintEntry]:
    return [
        HintEntry("React", "dangerouslySetInnerHTML 为 raw sink；默认 JSX 文本/属性转义；注意 href 协议校验与 target=_blank 的 rel。"),
        HintEntry("React", "href=\"javascript:...\" 在新版 React 有警告/拦截；旧版或手动 DOM 操作需单独评估。"),
        HintEntry("Vue", "v-html 是 raw sink；{{ }} 默认转义；v-bind:href 的协议处理取决于版本。"),
        HintEntry("Angular", "[innerHTML] 经 DomSanitizer；bypassSecurityTrust* 显式跳过清洗，仅知识索引。"),
        HintEntry("jQuery", ".html()/.append() 等多为 HTML sink；$() 选择器与 HTML 解析入口需区分；版本影响行为。"),
        HintEntry("通用", "框架转义只覆盖其模板路径；手动 innerHTML、eval-like API、第三方库仍可能形成缺口。"),
    ]


__all__ = [
    "SinkEntry",
    "HintEntry",
    "CATEGORY_LABELS",
    "CATEGORY_ORDER",
    "load_sinks",
    "load_clobbering_hints",
    "load_framework_hints",
]
