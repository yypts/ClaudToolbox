"""Elasticsearch vectors (7)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "elasticsearch"
    return vector(*args, **kwargs)


SCRIPT_FIELDS = (
    '{"script_fields":{"{NAME}":{"script":{"source":"{SCRIPT}"}}}}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "es-cluster-info", "集群健康 _cluster/health", "probe", "GET /_cluster/health",
            category="Elasticsearch · 探测",
            description="读取集群健康状态的 REST 路径骨架。",
            prerequisites=["Elasticsearch HTTP API 可达", "认证/角色允许"],
            version_notes="_cluster/health 长期可用；响应字段随版本增加。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "es-nodes", "节点枚举 _nodes", "probe", "GET /_nodes",
            category="Elasticsearch · 探测",
            description="枚举节点信息的 REST 路径骨架。",
            prerequisites=["Elasticsearch HTTP API 可达", "认证/角色允许"],
            version_notes="_nodes 长期可用；敏感字段随版本/配置过滤。",
            risk_note="只读骨架；不发送请求。", priority=1.6,
        ),
        V(
            "es-search", "查询骨架 _search", "probe", "GET /{INDEX}/_search",
            category="Elasticsearch · 探测",
            description="对索引执行搜索的路径骨架；{INDEX} 由用户替换。",
            prerequisites=["索引存在", "具备读权限"],
            version_notes="搜索 API 长期可用；查询 DSL 随版本扩展。",
            risk_note="只读骨架；不发送查询。",
            placeholder_names=["INDEX"], priority=1.0,
        ),
        V(
            "es-script-fields", "script_fields 脚本字段骨架", "command", SCRIPT_FIELDS,
            category="Elasticsearch · 命令执行骨架",
            description="script_fields 请求体骨架：{\"script_fields\":{\"{NAME}\":{\"script\":{\"source\":\"{SCRIPT}\"}}}}；不提供脚本内容。",
            injection_use="在脚本字段上下文验证 Painless 沙箱与版本差异的骨架。",
            prerequisites=["索引可查询", "脚本字段启用且角色允许", "Painless 沙箱允许脚本所需 API（版本相关）"],
            version_notes="Painless 为默认脚本语言（5.x+）；版本间沙箱白名单差异大；旧版 Groovy 已移除。",
            risk_note="仅骨架；不提供 Painless 脚本或利用载荷。",
            placeholder_names=["NAME", "SCRIPT"], priority=2.8,
        ),
        V(
            "es-painless-sandbox", "Painless 沙箱提示", "command", "",
            category="Elasticsearch · 沙箱提示",
            description="知识提示：Painless 默认沙箱禁用 Runtime、ProcessBuilder、文件/网络等敏感能力；不同版本的允许 API 白名单差异较大，不能假定可执行任意代码。",
            prerequisites=["脚本上下文与角色允许", "版本相关沙箱策略"],
            version_notes="Painless 沙箱随 Elasticsearch 版本更新。",
            risk_note="仅知识提示；不提供脚本或沙箱绕过。", tags=["knowledge"],
        ),
        V(
            "es-groovy-note", "Groovy 脚本提示", "command", "",
            category="Elasticsearch · 版本提示",
            description="知识提示：旧版 Elasticsearch 曾支持 Groovy 动态脚本，自 1.4.3/1.5+ 默认禁用并在后续版本移除；现代版本不应默认假设 Groovy 可用。",
            prerequisites=["仅旧版本", "相关脚本设置允许"],
            version_notes="Groovy 脚本在旧版本存在，后续版本移除。",
            risk_note="仅知识提示；不提供 Groovy 载荷。", tags=["knowledge"],
        ),
        V(
            "es-log4j-note", "Log4j 相关提示", "command", "",
            category="Elasticsearch · 版本提示",
            description="知识提示：Log4j 相关漏洞（如 CVE-2021-44228）仅作公开安全知识提示，具体影响取决于 Elasticsearch 版本、打包的 Log4j 版本与补丁状态；本工具不构造 JNDI 或回调载荷。",
            prerequisites=["仅公开漏洞知识提示", "实际影响需用户在授权环境评估"],
            version_notes="受版本与补丁状态影响。",
            risk_note="仅知识提示；不提供利用载荷，不发送请求。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
