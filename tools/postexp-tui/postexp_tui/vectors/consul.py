"""Consul vectors (4)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "consul"
    return vector(*args, **kwargs)


KV_PUT = (
    "PUT /v1/kv/{KEY}\n"
    "Content-Type: text/plain\n\n"
    "{VALUE}"
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "consul-agent-self", "Agent 自身信息", "probe", "GET /v1/agent/self",
            category="Consul · 探测",
            description="读取本节点 Agent 配置与成员信息的路径骨架；部分字段可能暴露敏感配置。",
            prerequisites=["Consul HTTP API 可达", "ACL 允许 agent:read 或 ACL 未启用"],
            version_notes="接口长期存在；响应字段与 ACL 限制随版本变化。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "consul-kv-get", "读取 KV", "probe", "GET /v1/kv/{KEY}",
            category="Consul · 探测",
            description="读取指定键的路径骨架；{KEY} 由用户替换。",
            prerequisites=["Consul HTTP API 可达", "ACL 允许 kv:read 或未启用 ACL"],
            version_notes="KV API v1 长期稳定。",
            risk_note="只读骨架；不发送请求。",
            placeholder_names=["KEY"], priority=1.4,
        ),
        V(
            "consul-checks", "健康检查枚举", "probe", "GET /v1/agent/checks",
            category="Consul · 探测",
            description="枚举本节点健康检查的路径骨架。",
            prerequisites=["Consul HTTP API 可达", "ACL 允许 agent:read"],
            version_notes="接口长期存在；受 ACL 策略约束。",
            risk_note="只读骨架；不发送请求。", priority=1.0,
        ),
        V(
            "consul-kv-put", "写入 KV 骨架", "command", KV_PUT,
            category="Consul · 命令执行骨架",
            description="写入 KV 的路径与纯文本 Body 骨架；{KEY}、{VALUE} 由用户替换。Consul 不执行系统命令，KV 内容是否被上层应用消费取决于具体架构。",
            injection_use="在授权环境中验证 KV 写入权限；不保证命令执行。",
            prerequisites=["ACL 允许 kv:write 或 ACL 未启用", "路径 {KEY} 由用户确定"],
            version_notes="KV API v1 长期稳定；ACL 默认策略与权限模型随版本/配置变化。",
            risk_note="仅骨架；不发送请求、不写入真实 KV、不构造上层应用利用链。",
            placeholder_names=["KEY", "VALUE"], priority=2.2,
        ),
    ]


VECTORS = get_vectors()
