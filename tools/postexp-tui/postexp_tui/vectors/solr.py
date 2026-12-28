"""Solr vectors (4)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "solr"
    return vector(*args, **kwargs)


CONFIG_POST = (
    "POST /solr/{CORE}/config\n"
    "Content-Type: application/json\n\n"
    '{"set-property":{"{PROP}":"{VALUE}"}}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "solr-system-info", "系统信息", "probe", "GET /solr/admin/info/system",
            category="Solr · 探测",
            description="读取 Solr 系统信息的路径骨架。",
            prerequisites=["Solr HTTP API 可达", "未启用认证或具备访问权限"],
            version_notes="路径在 8.x/9.x 稳定；响应字段随版本变化。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "solr-select", "Select 查询", "probe", "GET /solr/{CORE}/select?q={QUERY}",
            category="Solr · 探测",
            description="Select 查询骨架；{CORE} 与 {QUERY} 由用户替换。",
            prerequisites=["Core/Collection 存在", "查询权限"],
            version_notes="查询 API 各版本通用；参数与字段取决于 schema。",
            risk_note="只读骨架；不发送查询、不提供注入 payload。",
            placeholder_names=["CORE", "QUERY"], priority=1.4,
        ),
        V(
            "solr-config-get", "读取配置", "probe", "GET /solr/{CORE}/config",
            category="Solr · 探测",
            description="读取核心配置的路径骨架；{CORE} 由用户替换。",
            prerequisites=["Core/Collection 存在", "配置读取权限"],
            version_notes="Config API 读取操作随版本/模式变化。",
            risk_note="只读骨架；不发送请求。",
            placeholder_names=["CORE"], priority=1.0,
        ),
        V(
            "solr-config", "Config API 写入骨架", "command", CONFIG_POST,
            category="Solr · 命令执行骨架",
            description="Config API 设置属性的路径与 JSON 骨架；{CORE}、{PROP}、{VALUE} 由用户替换。Config API 写入不等于系统命令执行，且可用性取决于版本与认证。",
            injection_use="在授权环境中验证 Config API 权限与可写配置。",
            prerequisites=["具备 Config API 写权限/认证", "Core/Collection 存在且配置集可修改", "属性 {PROP} 受支持"],
            version_notes="Config API 的操作与权限随 Solr 8/9 与运行模式变化；不提供历史组件利用链。",
            risk_note="仅骨架；不修改真实配置、不提供 Solr 利用链或 payload。",
            placeholder_names=["CORE", "PROP", "VALUE"], priority=2.4,
        ),
    ]


VECTORS = get_vectors()
