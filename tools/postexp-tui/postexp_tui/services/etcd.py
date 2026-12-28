"""etcd service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class EtcdService(ListedService):
    id = "etcd"
    name = "etcd"
    default_port = 2379
    auth_modes = [
        "无认证（未开启 RBAC/客户端证书）",
        "RBAC 用户密码（凭据占位）",
        "mTLS 客户端证书（凭据占位）",
    ]
    summary = "分布式键值存储；v2/v3 API 探测与 KV 写入骨架，不执行系统命令。"
    probe_list = ["GET /version", "GET /v2/keys/{KEY}"]
    exec_list = ["etcd-v2-kv-put", "etcd-v3-kv-put"]
    write_list = []
    persistence_list = []
    version_text = (
        "v2 API 在 etcd 3.5+ 默认禁用或移除（视版本与启动参数），v3 API 使用 gRPC-gateway；"
        "v3 KV 请求的 key/value 为 base64 编码；是否启用认证（RBAC/mTLS）由部署决定。"
    )
    prerequisites_list = [
        "etcd 客户端 API 可达；认证方式由用户在授权环境确认。",
        "v2 API 需服务端启用（版本/参数相关）；v3 API 需通过 gRPC-gateway 或客户端访问。",
        "本服务没有直接命令执行向量；KV 写入不保证上层消费或代码执行。",
    ]
    limitations_text = (
        "仅提供 HTTP 路径与 JSON/表单骨架，不发送请求、不写 KV、不提供 etcd 利用链。"
        "v3 的 key/value 为 base64 占位，真实值需用户自行编码替换。"
    )
    sandbox_text = (
        "etcd 通过 RBAC 与 mTLS 控制访问；v2 与 v3 的认证/授权模型不同；"
        "v2 默认在较新版本关闭；未授权访问通常发生于错误暴露的 2379 端口，本工具不扫描。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "etcd", "v2 KV API（/v2/keys）", "3.4 及以前可用；3.5+ 默认禁用/移除（视版本与参数）",
            ("v2 API 已启用", "认证/授权允许访问"),
            "仅骨架；不写真实键值。",
        ),
        VersionNote(
            "etcd", "v3 KV API（/v3/kv/put）", "3.x 的 gRPC-gateway 提供（视部署）",
            ("gRPC-gateway 可达或客户端可访问", "key/value 为 base64", "认证允许"),
            "仅 JSON 骨架；不发送请求。",
        ),
        VersionNote(
            "etcd", "RBAC / mTLS", "3.x；具体行为随版本/配置变化",
            ("是否启用认证由部署决定",),
            "不判断目标是否未授权。",
        ),
        VersionNote(
            "etcd", "GET /version", "3.x",
            ("客户端 API 可达",),
            "探测骨架；版本信息以响应为准。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /version",
            "当前服务为 etcd；请使用 HTTP/gRPC-gateway 路径骨架，如 GET /version。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /version",
            "当前服务为 etcd；没有 db.* shell，改用 etcd HTTP API 骨架。",
        ),
    ]


SERVICE = EtcdService()
