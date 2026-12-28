"""RabbitMQ vectors (3)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "rabbitmq"
    return vector(*args, **kwargs)


PUBLISH = (
    "POST /api/exchanges/{VHOST}/{NAME}/publish\n"
    "Content-Type: application/json\n\n"
    '{"properties":{},"routing_key":"{ROUTING_KEY}","payload":"{PAYLOAD}","payload_encoding":"string"}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "rabbitmq-overview", "Management API 概览", "probe", "GET /api/overview",
            category="RabbitMQ · 探测",
            description="读取 RabbitMQ management 概览信息的路径骨架。",
            prerequisites=["management HTTP API 可达", "具备 monitoring/management 用户权限（默认需登录）"],
            version_notes="Management API 随 RabbitMQ 3.x/4.x 有字段与权限差异。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "rabbitmq-queues", "队列枚举", "probe", "GET /api/queues",
            category="RabbitMQ · 探测",
            description="列出队列的路径骨架；默认分页与字段随版本变化。",
            prerequisites=["management API 可达", "具备相应用户权限"],
            version_notes="Management API 3.x/4.x 字段与分页略有差异。",
            risk_note="只读骨架；不发送请求。", priority=1.4,
        ),
        V(
            "rabbitmq-publish", "发布消息骨架", "command", PUBLISH,
            category="RabbitMQ · 命令执行骨架",
            description="通过 management API 发布消息的路径与 JSON 骨架；{VHOST}、{NAME}、{ROUTING_KEY}、{PAYLOAD} 由用户替换。消息内容是否被消费者执行取决于上层应用。",
            injection_use="在授权环境中验证 exchange 发布权限与路由条件；不发送消息。",
            prerequisites=["具备 management 用户与目标 vhost 写权限", "exchange {NAME} 存在", "routing_key/payload 占位由用户替换"],
            version_notes="Management API 3.x/4.x 差异；VHOST 名称可能需要 URL 编码（由用户处理）。",
            risk_note="仅骨架；不发布消息、不提供消息载荷、不构造反序列化利用链。",
            placeholder_names=["VHOST", "NAME", "ROUTING_KEY", "PAYLOAD"], priority=2.4,
        ),
    ]


VECTORS = get_vectors()
