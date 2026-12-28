"""MongoDB service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class MongoDBService(ListedService):
    id = "mongodb"
    name = "MongoDB"
    default_port = 27017
    auth_modes = [
        "无认证（未启用授权，常见于旧版/错误配置）",
        "SCRAM 账号密码（凭据占位）",
        "X.509 / LDAP 等外部认证（凭据占位，取决于部署）",
    ]
    summary = "文档数据库；shell 语法骨架与 wire protocol 不同，本工具只给 shell/命令面骨架，不连接数据库。"
    probe_list = ["db.version()", "db.adminCommand({listDatabases:1})"]
    exec_list = ["mongo-eval", "mongo-where", "mongo-mapreduce"]
    write_list = []
    persistence_list = []
    version_text = (
        "db.eval 仅适用于 MongoDB 3.x 及以下，4.x+ 默认禁用并在后续版本移除；"
        "$where 与 mapReduce 的可用性受版本、security.javascriptEnabled 等配置影响；"
        "db.loadServerScripts()/system.js 仅在旧版本或特定配置下可用。"
    )
    prerequisites_list = [
        "MongoDB 服务端口可达；认证与角色授权由用户在授权环境中确认。",
        "db.eval / $where / mapReduce 依赖服务端 JavaScript 与相应版本，现代版本通常禁用。",
        "本工具只给 mongo shell 风格骨架，不生成 wire protocol 报文。",
    ]
    limitations_text = (
        "仅提供 shell 语法骨架与版本提示，不连接 MongoDB、不发送查询、不提供 NoSQL 注入或 JavaScript 载荷。"
        "MapReduce 与 server-side JavaScript 的可用性必须由用户在授权环境验证。"
    )
    sandbox_text = (
        "现代 MongoDB 默认限制或移除服务端 JavaScript 执行面（db.eval、$where、mapReduce）；"
        "旧版本行为不等于新版本；系统集合与角色权限会进一步限制可见信息。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "mongodb", "db.eval(server-side JS)", "MongoDB 3.x 及以下",
            ("3.x 及以下版本", "服务端 JavaScript 未被禁用", "需要相应数据库权限"),
            "4.x+ 默认禁用，后续版本移除；仅骨架，不提供 JS 载荷。",
        ),
        VersionNote(
            "mongodb", "$where 查询谓词", "取决于版本与 security.javascriptEnabled",
            ("服务端 JavaScript 允许", "$where 未被配置/权限禁止"),
            "可用于查询上下文；本工具不提供注入载荷。",
        ),
        VersionNote(
            "mongodb", "mapReduce", "旧版本可用，4.x+ 逐步弃用/禁用",
            ("mapReduce 命令可用", "服务端 JavaScript 允许"),
            "仅骨架；不保证现代版本可用。",
        ),
        VersionNote(
            "mongodb", "db.loadServerScripts()/system.js", "旧版本/特定配置",
            ("system.js 集合可读", "服务端 JavaScript 允许"),
            "仅知识提示；不提供存储脚本内容。",
        ),
        VersionNote(
            "mongodb", "认证与角色", "版本/部署相关",
            ("SCRAM、X.509、LDAP 等由部署决定",),
            "未启用授权时风险更高；是否无认证需用户自行在授权环境确认。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"\b(?:EVAL|EVALSHA)\s+\"",
            "Redis EVAL 语法",
            'db.eval("{JS_CODE}")',
            "当前服务为 MongoDB；Redis 的 EVAL 不可用，且 db.eval 仅旧版本可用，按版本提示使用。",
        ),
        CompatHint(
            r"^\s*INFO\s*$",
            "Redis INFO 语法",
            "db.version()",
            "当前服务为 MongoDB；版本探测可用 db.version()，数据库枚举可用 db.adminCommand({listDatabases:1})。",
        ),
        CompatHint(
            r"CONFIG\s+GET",
            "Redis CONFIG GET 语法",
            "db.adminCommand({listDatabases:1})",
            "当前服务为 MongoDB；没有 CONFIG GET，先用数据库枚举骨架。",
        ),
    ]


SERVICE = MongoDBService()
