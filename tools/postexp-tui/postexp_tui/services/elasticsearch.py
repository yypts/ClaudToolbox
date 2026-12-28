"""Elasticsearch service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class ElasticsearchService(ListedService):
    id = "elasticsearch"
    name = "Elasticsearch"
    default_port = 9200
    auth_modes = [
        "无认证（未启用安全功能，常见于开发/旧版配置）",
        "Basic 认证（凭据占位）",
        "API Key / Token（凭据占位）",
    ]
    summary = "搜索与分析引擎；REST API 探测与脚本字段骨架，脚本沙箱与版本强相关。"
    probe_list = ["GET /_cluster/health", "GET /_nodes", "GET /{INDEX}/_search"]
    exec_list = ["es-script-fields"]
    write_list = []
    persistence_list = []
    version_text = (
        "Painless 是默认脚本语言；不同版本的脚本沙箱白名单与可用 API 差异大。"
        "Groovy 脚本自 Elasticsearch 1.4.3/1.5+ 起默认禁用并在后续版本移除；"
        "Log4j 相关漏洞（如 CVE-2021-44228）仅作知识提示，本工具不构造载荷。"
    )
    prerequisites_list = [
        "Elasticsearch HTTP API 可达；认证与角色权限由用户在授权环境中确认。",
        "脚本字段要求目标索引可查询并允许脚本；Painless 沙箱可能拒绝敏感 API。",
        "版本差异大；本工具不指纹识别、不发送查询。",
    ]
    limitations_text = (
        "仅提供 REST 路径与 JSON 骨架，不发送 HTTP 请求、不提供脚本载荷或利用链。"
        "Painless/Groovy/Log4j 说明只是版本知识索引，不代表目标存在对应漏洞。"
    )
    sandbox_text = (
        "Painless 默认沙箱禁用 Runtime、ProcessBuilder、文件/网络等敏感能力；"
        "脚本上下文（script_fields、脚本查询、ingest pipeline 等）可用 API 不同；"
        "旧版 Groovy 脚本已从新版本移除。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "elasticsearch", "script_fields / Painless", "5.x+ 默认 Painless，6.x/7.x/8.x 沙箱差异大",
            ("索引可查询", "脚本字段启用且角色允许", "脚本未被集群设置禁止"),
            "沙箱默认禁用 Runtime/ProcessBuilder 等；仅骨架，不提供脚本载荷。",
        ),
        VersionNote(
            "elasticsearch", "Groovy 脚本", "旧版（1.x 时代），后续版本移除",
            ("仅旧版本可能支持",),
            "仅知识提示；本工具不构造 Groovy 脚本载荷。",
        ),
        VersionNote(
            "elasticsearch", "Painless 沙箱白名单", "随版本更新变化",
            ("具体可用 API 取决于版本与集群配置",),
            "不能仅凭版本假设可执行任意代码；以授权环境测试为准。",
        ),
        VersionNote(
            "elasticsearch", "Log4j / CVE-2021-44228 等", "受版本与补丁影响",
            ("仅作公开漏洞知识提示",),
            "本工具不构造 JNDI 或其它利用载荷，不发送回调请求。",
        ),
        VersionNote(
            "elasticsearch", "安全功能（认证/TLS）", "6.8/7.x+ 提供，部署配置决定",
            ("是否启用安全功能由部署决定",),
            "未启用时可能无认证访问；是否为授权目标由用户确认。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:EVAL|INFO|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /_cluster/health",
            "当前服务为 Elasticsearch；请使用 REST 路径骨架，如 GET /_cluster/health、GET /_nodes。",
        ),
        CompatHint(
            r"db\.(?:version|eval|adminCommand)\(",
            "MongoDB shell 语法",
            "GET /_cluster/health",
            "当前服务为 Elasticsearch；没有 db.* shell 语法，改用 REST API 骨架。",
        ),
    ]


SERVICE = ElasticsearchService()
