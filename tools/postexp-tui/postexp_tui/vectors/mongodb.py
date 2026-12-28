"""MongoDB vectors (6)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "mongodb"
    return vector(*args, **kwargs)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "mongo-version", "db.version() 版本探测", "probe", "db.version()",
            category="MongoDB · 探测",
            description="mongo shell 风格的版本查询骨架；本工具不连接数据库。",
            prerequisites=["MongoDB 服务可达", "认证与角色权限由用户确认"],
            version_notes="mongo shell 语法长期存在；版本信息以实际响应为准。",
            risk_note="只读骨架；不发送查询。", priority=2.0,
        ),
        V(
            "mongo-list-dbs", "db.adminCommand listDatabases", "probe", "db.adminCommand({listDatabases:1})",
            category="MongoDB · 探测",
            description="列出数据库的 adminCommand 骨架；需要相应权限。",
            prerequisites=["当前用户具备 listDatabases 权限", "认证由用户确认"],
            version_notes="listDatabases 长期可用；权限限制随版本/角色变化。",
            risk_note="只读骨架；不发送查询。", priority=1.8,
        ),
        V(
            "mongo-eval", "db.eval $eval 骨架", "command", 'db.eval("{JS_CODE}")',
            category="MongoDB · 命令执行骨架",
            description="旧版 MongoDB 的 server-side JavaScript 执行骨架；本工具不提供 JavaScript 载荷。",
            injection_use="仅在旧版本且服务端 JavaScript 允许时作为语法骨架；不保证可用。",
            prerequisites=["MongoDB 3.x 及以下", "服务端 JavaScript 未被禁用", "具备相应数据库权限"],
            version_notes="db.eval 仅适用于 MongoDB 3.x 及以下；4.x+ 默认禁用，后续版本移除。",
            risk_note="仅骨架；不提供 JS 载荷，不连接数据库。",
            placeholder_names=["JS_CODE"], priority=2.8,
        ),
        V(
            "mongo-where", "$where 查询骨架", "command", 'db.{COLL}.find({$where:"{JS_CODE}"})',
            category="MongoDB · 命令执行骨架",
            description="$where JavaScript 谓词骨架；{COLL} 与 {JS_CODE} 由用户替换。",
            injection_use="旧版/允许服务端 JavaScript 的查询上下文骨架。",
            prerequisites=["$where 未被禁用", "服务端 JavaScript 允许", "集合与字段由用户确认"],
            version_notes="需 $where 未被 security.javascriptEnabled 等配置禁用；4.x+ 默认限制更强。",
            risk_note="仅骨架；不提供 JS 载荷或注入语句。",
            placeholder_names=["COLL", "JS_CODE"], priority=2.2,
        ),
        V(
            "mongo-mapreduce", "mapReduce 骨架", "command", "db.{COLL}.mapReduce({MAP},{REDUCE},{OUT})",
            category="MongoDB · 命令执行骨架",
            description="mapReduce 命令骨架；{COLL}、{MAP}、{REDUCE}、{OUT} 均为占位符。",
            injection_use="仅在 mapReduce 与服务端 JavaScript 可用时作为骨架。",
            prerequisites=["mapReduce 命令可用", "服务端 JavaScript 允许", "集合存在"],
            version_notes="mapReduce 在 4.x+ 逐步弃用/禁用；行为取决于版本与配置。",
            risk_note="仅骨架；不提供 JavaScript 函数内容。",
            placeholder_names=["COLL", "MAP", "REDUCE", "OUT"], priority=1.4,
        ),
        V(
            "mongo-functions-note", "system.js / loadServerScripts 提示", "command", "",
            category="MongoDB · 限制提示",
            description="知识提示：db.loadServerScripts() 与 system.js 集合仅在旧版本或特定配置下可用；现代版本通常不鼓励/限制 server-side JavaScript。",
            prerequisites=["旧版本或特定配置", "system.js 集合存在且可读"],
            version_notes="旧版本/特定配置相关；4.x+ 默认限制。",
            risk_note="仅知识提示；不提供存储脚本内容。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
