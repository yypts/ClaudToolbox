"""CouchDB service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class CouchDBService(ListedService):
    id = "couchdb"
    name = "CouchDB"
    default_port = 5984
    auth_modes = [
        "无认证（旧版 admin party 或错误配置；新版默认需管理员）",
        "Admin 账号密码（凭据占位）",
        "会话 Cookie / Basic（凭据占位）",
    ]
    summary = "文档数据库；数据库/配置/文档/复制 API 骨架，复制任务可能触发外连。"
    probe_list = ["GET /_all_dbs", "GET /_node/_local/_config"]
    exec_list = ["couchdb-put-doc", "couchdb-replicator"]
    write_list = []
    persistence_list = []
    version_text = (
        "CouchDB 2.x/3.x 配置端点通常为 /_node/_local/_config（旧版有 /_config 差异）；"
        "3.x 默认需要管理员认证，旧版 admin party 在 3.x 已移除；"
        "PUT 文档不会执行系统命令；POST /_replicator 可让服务端发起出站复制（需授权与权限）。"
    )
    prerequisites_list = [
        "CouchDB HTTP API 可达；认证方式与管理员权限由用户确认。",
        "写文档需要数据库写权限；复制任务需要管理员或相应复制权限。",
        "复制骨架会使用 {SOURCE_URL}/{TARGET_URL} 占位，本工具不填真实地址、不触发复制。",
    ]
    limitations_text = (
        "仅提供 HTTP 路径与 JSON 骨架，不发送请求、不写文档、不创建复制任务、不构造 SSRF 或利用载荷。"
        "文档内容是否被上层应用消费取决于具体业务。"
    )
    sandbox_text = (
        "CouchDB 3.x 默认要求管理员账号；管理员 party 模式已移除；"
        "复制任务受管理员权限、数据库安全设置与网络策略限制；"
        "配置端点可读取服务器配置，但本工具不发送请求。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "couchdb", "GET /_all_dbs、/_node/_local/_config", "2.x/3.x 路径；旧版有差异",
            ("HTTP API 可达", "配置端点需要管理员/相应权限"),
            "探测骨架；不发送请求。",
        ),
        VersionNote(
            "couchdb", "PUT /{DB}/{DOC}", "2.x/3.x 通用",
            ("数据库存在", "具备写权限", "文档字段由用户替换"),
            "仅文档写入骨架；不提供文档内容或命令执行。",
        ),
        VersionNote(
            "couchdb", "POST /_replicator", "2.x/3.x 通用",
            ("管理员或复制权限", "source/target URL 由用户提供", "需注意出站连接条件"),
            "仅骨架；不创建复制、不发起出站请求；出站受限时不适用。",
        ),
        VersionNote(
            "couchdb", "admin party / 默认认证", "3.x 已移除 admin party，默认需管理员",
            ("是否启用认证由部署与版本决定",),
            "不判定目标配置；仅版本知识提示。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /_all_dbs",
            "当前服务为 CouchDB；请使用 CouchDB HTTP API 骨架，如 GET /_all_dbs。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /_all_dbs",
            "当前服务为 CouchDB；没有 db.* shell，改用 CouchDB HTTP API 骨架。",
        ),
    ]


SERVICE = CouchDBService()
