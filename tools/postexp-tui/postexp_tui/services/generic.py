"""Generic TCP (gopher placeholder) service profile."""
from __future__ import annotations

from ..models import VersionNote
from .base import ListedService


class GenericTCPService(ListedService):
    id = "generic"
    name = "通用 TCP（gopher 占位）"
    default_port = 0
    auth_modes = ["取决于应用层协议", "可能无认证（上下文决定）"]
    summary = "未知协议/服务的手动占位模式；只提供 gopher URL 骨架，不建立连接。"
    probe_list = []
    exec_list = ["generic-gopher"]
    write_list = []
    persistence_list = []
    version_text = "取决于具体应用层协议；gopher 封装仅为字符串占位。"
    prerequisites_list = [
        "用户已明确授权目标与协议上下文。",
        "需自行确认应用层协议、编码方式与端口；本工具不扫描、不探测。",
        "gopher 封装是否被客户端/网关允许取决于具体环境。",
    ]
    limitations_text = (
        "只提供 gopher URL 字符串骨架，不发送任何数据，不构造完整利用链，不识别协议。"
        "本模式不会自动切换服务或推断版本。"
    )
    sandbox_text = "无服务专属沙箱；限制完全来自目标应用与网络路径，需用户在授权环境中评估。"
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "generic", "gopher URL 封装", "取决于客户端支持与网络策略",
            ("协议内容与端口由用户确定", "客户端/网关允许 gopher URL"),
            "仅字符串骨架；不发送数据。",
        ),
        VersionNote(
            "generic", "通用 TCP 上下文", "无版本概念",
            ("需用户提供应用层协议知识",),
            "本工具不识别协议、不扫描端口。",
        ),
    ]


SERVICE = GenericTCPService()
