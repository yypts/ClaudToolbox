"""Apache Solr service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class SolrService(ListedService):
    id = "solr"
    name = "Solr"
    default_port = 8983
    auth_modes = [
        "无认证（未配置认证/插件）",
        "Basic Auth（AuthenticationPlugin，凭据占位）",
        "Kerberos/其它插件（凭据占位，取决于部署）",
    ]
    summary = "搜索平台；系统信息/查询/Config API 骨架，Config API 可写但不等同于命令执行。"
    probe_list = ["GET /solr/admin/info/system", "GET /solr/{CORE}/select?q={QUERY}"]
    exec_list = ["solr-config"]
    write_list = []
    persistence_list = []
    version_text = (
        "Solr 8/9 默认不启用认证时 API 可公开访问（由部署决定）；"
        "Config API 的可用操作与权限随版本/认证配置变化；"
        "旧版 Velocity 响应模板等历史攻击面不在本工具载荷范围内；"
        "查询语法与字段/集合命名由具体 schema 决定。"
    )
    prerequisites_list = [
        "Solr HTTP API 可达；是否启用认证由用户在授权环境确认。",
        "Config API 需相应权限与可写配置；{CORE} 为集合/核心占位。",
        "本服务不提供直接命令执行；Config API 写入不等于系统命令执行。",
    ]
    limitations_text = (
        "仅提供 REST 路径与 JSON 骨架，不发送请求、不修改配置、不提供 Solr 利用链或 Velocity 模板载荷。"
        "Config API 的实际可用性取决于版本、认证、Collection API 与配置集。"
    )
    sandbox_text = (
        "Solr 通过 AuthenticationPlugin/AuthorizationPlugin 控制访问；"
        "Config API 默认可能允许部分操作，但受运行模式（standalone/Cloud）与权限影响；"
        "历史漏洞仅作知识提示，不代表目标版本受影响。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "solr", "GET /solr/admin/info/system", "8.x/9.x 路径稳定",
            ("HTTP API 可达", "认证未启用或具备访问权限"),
            "探测骨架；不发送请求。",
        ),
        VersionNote(
            "solr", "Select 查询 /solr/{CORE}/select", "各版本通用",
            ("Core/Collection 存在", "查询权限",
            ),
            "仅查询骨架，不提供注入 payload。",
        ),
        VersionNote(
            "solr", "Config API", "随版本、运行模式与权限变化",
            ("认证允许 Config API 写操作", "Core/Collection 可修改"),
            "仅骨架；不修改真实配置，不代表代码执行。",
        ),
        VersionNote(
            "solr", "历史组件（Velocity 响应模板等）", "旧版本/特定配置",
            ("仅公开历史知识提示",),
            "本工具不提供相关载荷或利用链。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /solr/admin/info/system",
            "当前服务为 Solr；请使用 Solr HTTP API 路径骨架，如 /solr/admin/info/system。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /solr/admin/info/system",
            "当前服务为 Solr；没有 db.* shell，改用 Solr HTTP API 骨架。",
        ),
    ]


SERVICE = SolrService()
