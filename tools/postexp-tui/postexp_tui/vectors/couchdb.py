"""CouchDB vectors (4)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "couchdb"
    return vector(*args, **kwargs)


PUT_DOC = (
    "PUT /{DB}/{DOC}\n"
    "Content-Type: application/json\n\n"
    '{"_id":"{DOC}","{FIELD}":"{VALUE}"}'
)
REPLICATOR = (
    "POST /_replicator\n"
    "Content-Type: application/json\n\n"
    '{"source":"{SOURCE_URL}","target":"{TARGET_URL}","create_target":false}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "couchdb-all-dbs", "数据库枚举", "probe", "GET /_all_dbs",
            category="CouchDB · 探测",
            description="列出数据库的路径骨架。",
            prerequisites=["CouchDB HTTP API 可达", "管理员/相应读取权限（版本与配置相关）"],
            version_notes="CouchDB 3.x 默认需要管理员认证；2.x/1.x 默认行为不同。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "couchdb-config", "配置枚举", "probe", "GET /_node/_local/_config",
            category="CouchDB · 探测",
            description="读取节点配置的路径骨架；不同版本可能使用 /_config 或 /_node/_local/_config。",
            prerequisites=["CouchDB HTTP API 可达", "管理员权限（通常）"],
            version_notes="2.x/3.x 常使用 /_node/_local/_config；旧版有 /_config 差异。",
            risk_note="只读骨架；可能读取敏感配置；本工具不发送请求。", priority=1.6,
        ),
        V(
            "couchdb-put-doc", "写入文档骨架", "command", PUT_DOC,
            category="CouchDB · 命令执行骨架",
            description="写入文档的路径与 JSON 骨架；{DB}、{DOC}、{FIELD}、{VALUE} 由用户替换。CouchDB 不执行系统命令。",
            injection_use="在授权环境中验证数据库写权限；不保证上层应用消费。",
            prerequisites=["数据库 {DB} 存在", "具备写权限", "字段内容由用户确定"],
            version_notes="文档 API 2.x/3.x 通用；权限与安全设置随版本变化。",
            risk_note="仅骨架；不写入真实文档、不提供利用载荷。",
            placeholder_names=["DB", "DOC", "FIELD", "VALUE"], priority=2.2,
        ),
        V(
            "couchdb-replicator", "复制任务骨架", "command", REPLICATOR,
            category="CouchDB · 命令执行骨架",
            description="POST /_replicator 的路径与 JSON 骨架；{SOURCE_URL}、{TARGET_URL} 由用户替换。复制任务会让服务端发起出站连接，仅在授权环境中使用；本工具不触发复制。",
            injection_use="在授权环境中验证复制权限与出站条件。",
            prerequisites=["管理员或复制权限", "source/target URL 由用户提供且网络可达", "目标端认证/数据库条件满足"],
            version_notes="CouchDB 2.x/3.x 支持 /_replicator；权限与出站策略随部署变化。",
            risk_note="仅骨架；不创建复制任务、不发起任何连接；出站受限时不适用。",
            placeholder_names=["SOURCE_URL", "TARGET_URL"],
            conflicts=["egress-limited", "filter-http", "filter-https"],
            requires_egress=True, priority=2.0,
        ),
    ]


VECTORS = get_vectors()
