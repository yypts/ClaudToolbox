"""Event-handler knowledge catalog (119 presets, grouped by category)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EventPreset:
    name: str
    category: str
    category_label: str
    trigger: str
    browser_support: str
    notes: str
    usable_in_tags: tuple[str, ...]

    def skeleton(self) -> str:
        return f"{self.name}={{JSCode}}"

    def searchable_text(self) -> str:
        return " ".join(
            (
                self.name,
                self.category,
                self.category_label,
                self.trigger,
                self.browser_support,
                self.notes,
                " ".join(self.usable_in_tags),
            )
        )

    @property
    def short_support(self) -> str:
        support = self.browser_support
        if support.startswith("Chrome / Firefox / Safari / Edge（现代标准事件）"):
            return "现代浏览器"
        if support.startswith("Chrome / Safari / Edge（WebKit"):
            return "WebKit 前缀"
        return support


CATEGORY_LABELS: dict[str, str] = {
    "interaction": "交互类",
    "keyboard": "键盘类",
    "form": "表单/焦点类",
    "load": "加载/媒体生命周期类",
    "animation": "动画/过渡类",
    "pointer": "指针类",
    "drag": "拖拽类",
    "clipboard": "剪贴板类",
    "window": "窗口/文档类",
    "media": "媒体/其他类",
}

CATEGORY_ORDER: tuple[str, ...] = tuple(CATEGORY_LABELS)

_GROUPS: dict[str, list[str]] = {
    "interaction": [
        "onclick",
        "ondblclick",
        "onmousedown",
        "onmouseup",
        "onmouseover",
        "onmousemove",
        "onmouseout",
        "onmouseenter",
        "onmouseleave",
        "oncontextmenu",
        "onwheel",
    ],
    "keyboard": [
        "onkeydown",
        "onkeyup",
        "onkeypress",
        "onbeforeinput",
        "oninput",
        "oncompositionstart",
        "oncompositionupdate",
        "oncompositionend",
    ],
    "form": [
        "onfocus",
        "onblur",
        "onfocusin",
        "onfocusout",
        "onchange",
        "onsubmit",
        "onreset",
        "onselect",
        "oninvalid",
        "onsearch",
        "onformdata",
    ],
    "load": [
        "onload",
        "onerror",
        "onabort",
        "onbeforeunload",
        "onunload",
        "onpageshow",
        "onpagehide",
        "onloadstart",
        "onloadeddata",
        "onloadedmetadata",
        "oncanplay",
        "oncanplaythrough",
        "ondurationchange",
        "onemptied",
        "onended",
        "onpause",
        "onplay",
        "onplaying",
        "onprogress",
        "onratechange",
        "onseeked",
        "onseeking",
        "onstalled",
        "onsuspend",
        "ontimeupdate",
        "onvolumechange",
        "onwaiting",
    ],
    "animation": [
        "onanimationstart",
        "onanimationend",
        "onanimationiteration",
        "onanimationcancel",
        "ontransitionend",
        "ontransitionstart",
        "ontransitionrun",
        "ontransitioncancel",
    ],
    "pointer": [
        "onpointerdown",
        "onpointerup",
        "onpointermove",
        "onpointerover",
        "onpointerout",
        "onpointerenter",
        "onpointerleave",
        "onpointercancel",
        "ongotpointercapture",
        "onlostpointercapture",
        "onauxclick",
    ],
    "drag": [
        "ondrag",
        "ondragstart",
        "ondragend",
        "ondragenter",
        "ondragleave",
        "ondragover",
        "ondrop",
    ],
    "clipboard": [
        "oncopy",
        "oncut",
        "onpaste",
        "onbeforecopy",
        "onbeforecut",
        "onbeforepaste",
    ],
    "window": [
        "onresize",
        "onscroll",
        "onscrollend",
        "onhashchange",
        "onpopstate",
        "onmessage",
        "onstorage",
        "onbeforeprint",
        "onafterprint",
        "onbeforematch",
        "onbeforetoggle",
    ],
    "media": [
        "ontoggle",
        "onstart",
        "onfinish",
        "onactivate",
        "oncancel",
        "onclose",
        "oncuechange",
        "onenterpictureinpicture",
        "onleavepictureinpicture",
        "onfullscreenchange",
        "onfullscreenerror",
        "ongesturechange",
        "ongestureend",
        "ongesturestart",
        "onshow",
        "onwebkitanimationend",
        "onwebkitanimationiteration",
        "onwebkitanimationstart",
        "onwebkittransitionend",
    ],
}

_TRIGGERS: dict[str, str] = {
    "onclick": "鼠标/触摸点击元素时触发（用户交互）。",
    "ondblclick": "双击元素时触发。",
    "onmousedown": "鼠标按键在元素上按下时触发。",
    "onmouseup": "鼠标按键在元素上释放时触发。",
    "onmouseover": "指针移入元素或其子元素时触发。",
    "onmousemove": "指针在元素上移动时持续触发。",
    "onmouseout": "指针离开元素或其子元素时触发。",
    "onmouseenter": "指针首次进入元素边界时触发（不冒泡）。",
    "onmouseleave": "指针离开元素边界时触发（不冒泡）。",
    "oncontextmenu": "右键/上下文菜单触发时触发。",
    "onwheel": "滚轮在元素上滚动时触发。",
    "onkeydown": "键盘按键按下时触发。",
    "onkeyup": "键盘按键释放时触发。",
    "onkeypress": "产生字符输入的按键按下时触发（已废弃但仍被广泛支持）。",
    "onbeforeinput": "输入事件发生前触发，可观察输入类型。",
    "oninput": "输入值发生变化时触发。",
    "oncompositionstart": "输入法组合输入开始。",
    "oncompositionupdate": "输入法组合输入更新。",
    "oncompositionend": "输入法组合输入结束。",
    "onfocus": "元素获得焦点时触发（不冒泡）。",
    "onblur": "元素失去焦点时触发（不冒泡）。",
    "onfocusin": "元素获得焦点时触发（冒泡）。",
    "onfocusout": "元素失去焦点时触发（冒泡）。",
    "onchange": "表单值提交/失焦后确认变化时触发。",
    "onsubmit": "表单提交时触发。",
    "onreset": "表单重置时触发。",
    "onselect": "文本被选中时触发。",
    "oninvalid": "表单元素校验失败时触发。",
    "onsearch": "搜索输入框（type=search）确认搜索时触发。",
    "onformdata": "表单数据收集进入 FormData 时触发。",
    "onload": "资源/文档加载完成时触发。",
    "onerror": "资源加载失败或脚本错误时触发。",
    "onabort": "资源加载被中止时触发。",
    "onbeforeunload": "文档即将卸载前触发，可提示离开。",
    "onunload": "文档卸载时触发。",
    "onpageshow": "页面显示时触发（含从往返缓存恢复）。",
    "onpagehide": "页面隐藏/离开时触发。",
    "onloadstart": "媒体开始加载时触发。",
    "onloadeddata": "媒体当前帧数据加载完成时触发。",
    "onloadedmetadata": "媒体元数据加载完成时触发。",
    "oncanplay": "媒体可开始播放时触发。",
    "oncanplaythrough": "媒体可无缓冲播放至结尾时触发。",
    "ondurationchange": "媒体时长变化时触发。",
    "onemptied": "媒体被清空/重置时触发。",
    "onended": "媒体播放结束时触发。",
    "onpause": "媒体暂停时触发。",
    "onplay": "媒体开始播放时触发。",
    "onplaying": "媒体开始/恢复播放且数据可用时触发。",
    "onprogress": "媒体下载进度更新时触发。",
    "onratechange": "播放速率变化时触发。",
    "onseeked": "seek 操作完成后触发。",
    "onseeking": "seek 操作开始时触发。",
    "onstalled": "媒体数据不可用导致停滞时触发。",
    "onsuspend": "媒体加载被挂起时触发。",
    "ontimeupdate": "播放位置更新时触发。",
    "onvolumechange": "音量或静音状态变化时触发。",
    "onwaiting": "因缓冲等待数据时触发。",
    "onanimationstart": "CSS 动画开始时触发。",
    "onanimationend": "CSS 动画结束时触发。",
    "onanimationiteration": "CSS 动画每次迭代时触发。",
    "onanimationcancel": "CSS 动画被取消时触发。",
    "ontransitionend": "CSS 过渡结束时触发。",
    "ontransitionstart": "CSS 过渡开始时触发。",
    "ontransitionrun": "CSS 过渡处于运行阶段时触发。",
    "ontransitioncancel": "CSS 过渡被取消时触发。",
    "onpointerdown": "指针按下时触发。",
    "onpointerup": "指针释放时触发。",
    "onpointermove": "指针移动时触发。",
    "onpointerover": "指针移入元素时触发。",
    "onpointerout": "指针移出元素时触发。",
    "onpointerenter": "指针进入元素边界时触发（不冒泡）。",
    "onpointerleave": "指针离开元素边界时触发（不冒泡）。",
    "onpointercancel": "指针事件被取消时触发。",
    "ongotpointercapture": "元素获得指针捕获时触发。",
    "onlostpointercapture": "元素丢失指针捕获时触发。",
    "onauxclick": "非主键（中键/侧键）点击时触发。",
    "ondrag": "元素或选区被拖拽时持续触发。",
    "ondragstart": "拖拽开始时触发。",
    "ondragend": "拖拽操作结束时触发。",
    "ondragenter": "拖拽对象进入目标元素时触发。",
    "ondragleave": "拖拽对象离开目标元素时触发。",
    "ondragover": "拖拽对象在目标元素上移动时触发。",
    "ondrop": "拖拽对象在目标元素上放下时触发。",
    "oncopy": "复制选择内容时触发。",
    "oncut": "剪切选择内容时触发。",
    "onpaste": "粘贴内容时触发。",
    "onbeforecopy": "复制前触发（浏览器支持不一致）。",
    "onbeforecut": "剪切前触发（浏览器支持不一致）。",
    "onbeforepaste": "粘贴前触发（浏览器支持不一致）。",
    "onresize": "窗口或元素尺寸变化时触发。",
    "onscroll": "元素/文档滚动时触发。",
    "onscrollend": "滚动结束时触发（较新规范）。",
    "onhashchange": "URL 片段标识变化时触发。",
    "onpopstate": "历史记录条目激活/变化时触发。",
    "onmessage": "收到跨窗口/Worker 消息时触发。",
    "onstorage": "localStorage/sessionStorage 被其它文档修改时触发。",
    "onbeforeprint": "打印前触发。",
    "onafterprint": "打印后触发。",
    "onbeforematch": "beforematch 事件（内容匹配/隐藏直到查找）。",
    "onbeforetoggle": "popover/details 等元素切换前触发（较新规范）。",
    "ontoggle": "details/popover 等元素切换状态时触发。",
    "onstart": "SMIL/动画开始时触发（SVG/MathML 历史语义）。",
    "onfinish": "SMIL/动画结束时触发（SVG/MathML 历史语义）。",
    "onactivate": "元素被激活时触发（历史 IE/事件语义）。",
    "oncancel": "对话框/通知等取消时触发。",
    "onclose": "对话框/通知等关闭时触发。",
    "oncuechange": "文本轨道活动 cue 改变时触发。",
    "onenterpictureinpicture": "进入画中画时触发。",
    "onleavepictureinpicture": "离开画中画时触发。",
    "onfullscreenchange": "进入/退出全屏时触发。",
    "onfullscreenerror": "全屏请求失败时触发。",
    "ongesturechange": "手势变化（WebKit 历史手势事件）。",
    "ongestureend": "手势结束（WebKit 历史手势事件）。",
    "ongesturestart": "手势开始（WebKit 历史手势事件）。",
    "onshow": "上下文菜单/相关元素显示时触发（支持范围有限）。",
    "onwebkitanimationend": "带 WebKit 前缀的动画结束事件（兼容）。",
    "onwebkitanimationiteration": "带 WebKit 前缀的动画迭代事件（兼容）。",
    "onwebkitanimationstart": "带 WebKit 前缀的动画开始事件（兼容）。",
    "onwebkittransitionend": "带 WebKit 前缀的过渡结束事件（兼容）。",
}

_TAGS: dict[str, tuple[str, ...]] = {
    "onfocus": ("input", "button", "select", "textarea", "a", "*"),
    "onblur": ("input", "button", "select", "textarea", "a", "*"),
    "onfocusin": ("input", "button", "select", "textarea", "a", "*"),
    "onfocusout": ("input", "button", "select", "textarea", "a", "*"),
    "onerror": ("img", "script", "link", "video", "audio", "source", "input", "svg"),
    "onload": ("body", "iframe", "img", "script", "link", "svg", "video"),
    "onsubmit": ("form",),
    "onreset": ("form",),
    "onchange": ("input", "select", "textarea"),
    "oninput": ("input", "textarea", "select"),
    "onbeforeinput": ("input", "textarea"),
    "onselect": ("input", "textarea"),
    "oninvalid": ("input", "select", "textarea", "form"),
    "onsearch": ("input",),
    "onformdata": ("form",),
    "ontoggle": ("details", "dialog", "popover", "*"),
    "onbeforetoggle": ("details", "dialog", "popover", "*"),
    "oncopy": ("input", "textarea", "body", "*"),
    "oncut": ("input", "textarea", "body", "*"),
    "onpaste": ("input", "textarea", "body", "*"),
    "ondrop": ("div", "input", "textarea", "body", "*"),
    "onscroll": ("div", "body", "html", "*"),
    "onresize": ("body", "iframe", "svg", "*"),
    "onmessage": ("window", "iframe", "*"),
    "onhashchange": ("window", "body"),
    "onpopstate": ("window", "body"),
    "onstorage": ("window", "body"),
    "onbeforeunload": ("window", "body"),
    "onunload": ("window", "body"),
    "onpageshow": ("window", "body"),
    "onpagehide": ("window", "body"),
    "onbeforeprint": ("window", "body"),
    "onafterprint": ("window", "body"),
    "onkeydown": ("input", "textarea", "body", "*"),
    "onkeyup": ("input", "textarea", "body", "*"),
    "onkeypress": ("input", "textarea", "body", "*"),
    "onclick": ("button", "a", "input", "img", "div", "*"),
    "ondblclick": ("button", "a", "input", "img", "div", "*"),
    "onmouseover": ("img", "div", "a", "svg", "*"),
    "onmouseenter": ("img", "div", "a", "svg", "*"),
    "onmouseleave": ("img", "div", "a", "svg", "*"),
    "onplay": ("video", "audio"),
    "onpause": ("video", "audio"),
    "onended": ("video", "audio"),
    "oncanplay": ("video", "audio"),
    "onloadedmetadata": ("video", "audio"),
}

_WEBKIT_EVENTS = {
    "onwebkitanimationend",
    "onwebkitanimationiteration",
    "onwebkitanimationstart",
    "onwebkittransitionend",
    "ongesturechange",
    "ongestureend",
    "ongesturestart",
}


def _support_for(name: str) -> str:
    if name in _WEBKIT_EVENTS:
        return "Chrome / Safari / Edge（WebKit 兼容前缀）；Firefox 不支持"
    if name in {"onbeforecopy", "onbeforecut", "onbeforepaste", "onshow"}:
        return "现代浏览器支持不完全（按引擎/版本验证）"
    if name in {"onbeforematch", "onbeforetoggle", "onscrollend"}:
        return "Chrome / Edge / Firefox 较新版本；旧版可能不支持"
    if name in {"onsearch", "onformdata"}:
        return "现代 Chromium/Firefox 支持；Safari 需按版本验证"
    return "Chrome / Firefox / Safari / Edge（现代标准事件）"


def load_events() -> list[EventPreset]:
    events: list[EventPreset] = []
    for category in CATEGORY_ORDER:
        label = CATEGORY_LABELS[category]
        for name in _GROUPS[category]:
            tags = _TAGS.get(name, ("*",))
            notes = "事件处理器骨架仅含 {EVENT}={JSCode} 占位；实际触发依赖元素、状态与 CSP。"
            if name in _WEBKIT_EVENTS:
                notes = "历史 WebKit 前缀兼容事件；非标准，建议仅作对照知识。"
            if name in {"onerror", "onload"}:
                notes = "常作为 img/svg/script/iframe 等资源的自动触发事件；清洗器与 CSP 可阻断。"
            if name in {"onfocus", "onblur", "onfocusin", "onfocusout"}:
                notes = "焦点类事件可配合 autofocus 尝试自动触发；焦点策略与页面状态会影响。"
            events.append(
                EventPreset(
                    name=name,
                    category=category,
                    category_label=label,
                    trigger=_TRIGGERS[name],
                    browser_support=_support_for(name),
                    notes=notes,
                    usable_in_tags=tags,
                )
            )
    return events


__all__ = ["EventPreset", "CATEGORY_LABELS", "CATEGORY_ORDER", "load_events"]
