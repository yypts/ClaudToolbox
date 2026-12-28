"""RabbitMQ management API service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class RabbitMQService(ListedService):
    id = "rabbitmq"
    name = "RabbitMQ"
    default_port = 15672
    auth_modes = [
        "无认证（管理 API 默认需要登录，极少数错误配置例外）",
        "账号密码 / 管理用户（凭据占位）",
        "HTTP API 可能仅暴露于内网（上下文限制）",
    ]
    summary = "消息队列管理 HTTP API；队列/交换机探测与发布消息骨架，不保证命令执行。"
    probe_list = ["GET /api/overview", "GET /api/queues"]
    exec_list = ["rabbitmq-publish"]
    write_list = []
    persistence_list = []
    version_text = (
        "Management HTTP API 随 RabbitMQ 3.x/4.x 有路径、字段与权限差异；"
        "默认管理端口 15672，AMQP 端口 5672；发布消息需要 management 用户与对应 vhost 权限；"
        "消息是否被消费者执行取决于上层应用。"
    )
    prerequisites_list = [
        "RabbitMQ management API 可达；默认需要登录，凭据由用户提供。",
        "发布消息需要用户对目标 vhost/exchange 具有 write 权限；{VHOST}/{NAME} 需用户替换。",
        "本服务不提供直接命令执行；消息内容是否被消费并在应用中触发行为取决于架构。",
    ]
    limitations_text = (
        "仅提供 HTTP 路径与 JSON 骨架，不发送请求、不发布消息、不构造反序列化/消息载荷。"
        "管理 API 与 AMQP 协议是两套接口，本工具只覆盖管理 API 的骨架。"
    )
    sandbox_text = (
        "RabbitMQ 通过用户标签（administrator/monitoring/management 等）与 vhost 权限控制管理 API；"
        "默认只监听本地或受限网络；是否可访问由部署决定；"
        "发布消息不会在 broker 侧执行系统命令。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "rabbitmq", "Management API /api/overview、/api/queues", "3.x/4.x 字段与分页略有差异",
            ("management 端口可达", "已认证且具备 monitoring/management 权限"),
            "探测骨架；不发送请求。",
        ),
        VersionNote(
            "rabbitmq", "POST /api/exchanges/{VHOST}/{NAME}/publish", "Management API 3.x/4.x",
            ("用户具备目标 vhost 写权限", "exchange 存在", "routing_key/payload 占位需替换"),
            "仅骨架；不发布消息、不提供 payload。",
        ),
        VersionNote(
            "rabbitmq", "默认端口", "15672 management；5672 AMQP",
            ("部署配置可能修改端口",),
            "仅默认值提示；不扫描端口。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /api/overview",
            "当前服务为 RabbitMQ；请使用 management HTTP API 骨架，如 GET /api/overview。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /api/overview",
            "当前服务为 RabbitMQ；没有 db.* shell，改用管理 API 骨架。",
        ),
    ]


SERVICE = RabbitMQService()
