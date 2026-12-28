"""Zabbix vectors (3)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "zabbix"
    return vector(*args, **kwargs)


SCRIPT = (
    "POST /zabbix.php?action=script.execute\n"
    "Content-Type: application/json\n\n"
    '{"scriptid":"{SCRIPT_ID}","hostid":"{HOST_ID}","parameters":["{SCRIPT}"]}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "zabbix-version", "Web 前端探测", "probe", "GET /",
            category="Zabbix · 探测",
            description="访问 Web 前端根路径的骨架；版本信息需在授权环境的响应中观察，本工具不发送请求。",
            prerequisites=["Zabbix Web 前端可达"],
            version_notes="Web 前端路径与版本呈现随版本变化。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "zabbix-script", "脚本执行 API 骨架", "command", SCRIPT,
            category="Zabbix · 命令执行骨架",
            description="POST /zabbix.php?action=script.execute 与最小 JSON 请求体骨架；{SCRIPT_ID}、{HOST_ID}、{SCRIPT} 由用户替换，需认证与脚本权限。",
            injection_use="在授权 Zabbix 环境中确认脚本执行权限与脚本配置；不执行脚本。",
            prerequisites=["已认证且角色允许执行脚本", "脚本 {SCRIPT_ID} 已配置", "主机 {HOST_ID} 存在且允许执行"],
            version_notes="Zabbix 5.x/6.x/7.x 的 API 参数与认证流程有差异；部分版本使用 session 或 API token。",
            risk_note="仅骨架；不提供脚本内容、认证绕过或完整利用链。",
            placeholder_names=["SCRIPT_ID", "HOST_ID", "SCRIPT"], priority=2.6,
        ),
        V(
            "zabbix-item-note", "Item 键提示", "command", "",
            category="Zabbix · 限制提示",
            description="知识提示：system.run 等 Item 键依赖 Zabbix agent 的远程命令配置（EnableRemoteCommands、UserParameter 等）与权限；不能仅凭 Web API 可达假定可执行命令。",
            prerequisites=["agent 配置允许", "监控项/权限允许"],
            version_notes="agent 配置项与默认值随版本/发行版变化。",
            risk_note="仅知识提示；不发送 Item 请求。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
