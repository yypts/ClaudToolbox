"""Consul service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class ConsulService(ListedService):
    id = "consul"
    name = "Consul"
    default_port = 8500
    auth_modes = [
        "无认证（ACL 未启用/默认策略允许）",
        "ACL Token（凭据占位）",
        "TLS 客户端证书（凭据占位，取决于部署）",
    ]
    summary = "服务发现与键值存储；Agent/KV/Health API 骨架，写 KV 不等于命令执行。"
    probe_list = ["GET /v1/agent/self", "GET /v1/kv/{KEY}", "GET /v1/agent/checks"]
    exec_list = ["consul-kv-put"]
    write_list = []
    persistence_list = []
    version_text = (
        "HTTP API /v1 长期稳定；ACL 是否启用、默认策略与管理权限随版本和配置变化；"
        "Consul 本身不执行系统命令，KV 写入可能被上层应用/模板消费（属于应用层问题）；"
        "部分版本/配置对 /v1/agent/self 等接口有信息暴露差异。"
    )
    prerequisites_list = [
        "Consul HTTP API 可达；ACL 与认证由用户在授权环境确认。",
        "写 KV 需 ACL 允许 kv:write，或 ACL 未启用/默认策略允许。",
        "本服务没有直接命令执行向量；KV 写入是键值操作，不保证代码执行。",
    ]
    limitations_text = (
        "仅提供 HTTP 路径、方法与占位符骨架，不发送请求、不写 KV、不提供上层应用利用链。"
        "Consul 的 KV 内容是否被模板/服务消费取决于具体应用。"
    )
    sandbox_text = (
        "Consul ACL 系统可对 KV、Agent、Node 等资源做细粒度控制；"
        "未启用 ACL 或默认策略 allow 时风险更高，但本工具不判断目标配置；"
        "HTTP API 通常为明文 8500，TLS/HTTPS 由部署决定。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "consul", "KV API /v1/kv/{KEY}", "1.x+ 长期稳定",
            ("ACL 允许 kv:read / kv:write 或 ACL 未启用",),
            "仅键值操作；不保证命令执行。",
        ),
        VersionNote(
            "consul", "Agent API /v1/agent/self、/v1/agent/checks", "1.x+ 长期稳定",
            ("HTTP API 可达", "受 ACL 策略约束"),
            "探测骨架；不发送请求。",
        ),
        VersionNote(
            "consul", "ACL 系统", "1.x+（策略语法与默认行为随版本/配置变化）",
            ("ACL 是否启用、默认策略、Token 权限由部署决定",),
            "不判定目标是否启用 ACL。",
        ),
        VersionNote(
            "consul", "TLS / HTTP 端口", "部署配置决定",
            ("8500 HTTP、8501 HTTPS 为常见默认值（视配置）",),
            "端口仅为默认值提示，本工具不扫描。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /v1/agent/self",
            "当前服务为 Consul；请使用 HTTP API 路径骨架，如 /v1/agent/self 或 /v1/kv/{KEY}。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /v1/agent/self",
            "当前服务为 Consul；没有 db.* shell，改用 Consul HTTP API 骨架。",
        ),
    ]


SERVICE = ConsulService()
