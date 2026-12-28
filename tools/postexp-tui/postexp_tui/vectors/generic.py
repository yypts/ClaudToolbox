"""Generic TCP (gopher placeholder) vectors (1)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def get_vectors() -> list[VectorPreset]:
    return [
        vector(
            "generic-gopher", "通用 gopher 封装骨架", "command", "gopher://{HOST}:{PORT}/_{PAYLOAD}",
            service="generic",
            category="通用 TCP · gopher 占位",
            description="仅一个 gopher URL 字符串骨架：gopher://{HOST}:{PORT}/_{PAYLOAD}；不建立连接、不解析域名、不发送数据。",
            injection_use="用户已明确应用层协议与授权范围时，自行替换 {HOST}、{PORT}、{PAYLOAD} 并完成编码。",
            prerequisites=["用户已确认授权目标与协议上下文", "应用层载荷与端口由用户提供"],
            version_notes="取决于具体应用层协议；gopher 封装仅为字符串占位。",
            risk_note="仅骨架；本工具不探测端口、不发送数据、不构造完整利用链。",
            placeholder_names=["HOST", "PORT", "PAYLOAD"],
            priority=1.0,
        ),
    ]


VECTORS = get_vectors()
