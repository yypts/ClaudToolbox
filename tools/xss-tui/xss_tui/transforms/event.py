"""Event-handler carrier transforms (the event catalog lives in events.py)."""

from __future__ import annotations

import html

from ._helpers import js_inner
from .base import Transform


class _EventCarrierTransform(Transform):
    template: str = ""
    context_scope = (
        "html_text",
        "html_attr_double",
        "html_attr_single",
        "html_attr_unquoted",
        "svg",
        "dom_sink",
        "event_handler_attr",
        "iframe_srcdoc",
    )

    def apply(self, payload: str) -> str:
        code = html.escape(js_inner(payload), quote=True)
        return self.template.format(code=code)


class EventWrapImgOnerrorTransform(_EventCarrierTransform):
    id = "evt_wrap_img_onerror"
    name = "事件载体：img onerror"
    category = "event"
    description = "把 JS 片段放入 img onerror 事件处理器骨架。"
    applicable_when = ("filter_script_keyword", "filter_space", "filter_event_handlers")
    template = '<img src=x onerror="{code}">'
    requires = ("img", "onerror")
    risk_note = "需要触发布局/图片加载失败；受 CSP 与事件属性清洗影响。"
    example = '<img src=x onerror="alert(1)">'


class EventWrapInputAutofocusTransform(_EventCarrierTransform):
    id = "evt_wrap_input_autofocus"
    name = "事件载体：input autofocus"
    category = "event"
    description = "把 JS 片段放入 input autofocus/onfocus 事件处理器骨架。"
    applicable_when = ("filter_script_keyword", "filter_event_handlers")
    template = '<input autofocus onfocus="{code}">'
    requires = ("input", "autofocus", "onfocus")
    risk_note = "自动聚焦取决于页面焦点策略；事件属性可被 CSP 阻断。"
    example = '<input autofocus onfocus="alert(1)">'


class EventWrapDetailsToggleTransform(_EventCarrierTransform):
    id = "evt_wrap_details_toggle"
    name = "事件载体：details ontoggle"
    category = "event"
    description = "把 JS 片段放入 details open/ontoggle 事件处理器骨架。"
    applicable_when = ("filter_script_keyword", "filter_event_handlers", "filter_space")
    template = '<details open ontoggle="{code}">'
    requires = ("details", "open", "ontoggle")
    risk_note = "依赖解析时 open 触发 toggle 的时机；不同版本行为可能不同。"
    example = '<details open ontoggle="alert(1)">'


class EventWrapVideoSourceTransform(_EventCarrierTransform):
    id = "evt_wrap_video_source"
    name = "事件载体：video source onerror"
    category = "event"
    description = "把 JS 片段放入 video/source onerror 事件处理器骨架。"
    applicable_when = ("filter_script_keyword", "filter_event_handlers")
    template = '<video><source onerror="{code}"></video>'
    requires = ("video", "source", "onerror")
    risk_note = "需要浏览器尝试加载媒体并失败；媒体策略/CSP 可能影响触发。"
    example = '<video><source onerror="alert(1)"></video>'


class EventWrapMarqueeStartTransform(_EventCarrierTransform):
    id = "evt_wrap_marquee_start"
    name = "事件载体：marquee onstart"
    category = "event"
    description = "把 JS 片段放入 marquee onstart 历史事件处理器骨架。"
    applicable_when = ("filter_script_keyword", "filter_event_handlers")
    template = '<marquee onstart="{code}">'
    requires = ("marquee", "onstart")
    risk_note = "marquee 是历史/已废弃元素；现代浏览器触发行为不一致，仅知识提示。"
    example = '<marquee onstart="alert(1)">'


BUILTIN_EVENT_TRANSFORMS: tuple[type[Transform], ...] = (
    EventWrapImgOnerrorTransform,
    EventWrapInputAutofocusTransform,
    EventWrapDetailsToggleTransform,
    EventWrapVideoSourceTransform,
    EventWrapMarqueeStartTransform,
)
