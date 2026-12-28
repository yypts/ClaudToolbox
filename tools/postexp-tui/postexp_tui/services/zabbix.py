"""Zabbix service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class ZabbixService(ListedService):
    id = "zabbix"
    name = "Zabbix"
    default_port = 80
    auth_modes = [
        "无认证（Web 前端/API 极少见）",
        "账号登录 / API Token（凭据占位）",
        "管理员脚本权限（脚本执行需要）",
    ]
    summary = "监控平台 Web/API；脚本执行与 Item 键相关骨架，需要认证与相应权限。"
    probe_list = ["GET /"]
    exec_list = ["zabbix-script"]
    write_list = []
    persistence_list = []
    version_text = (
        "Zabbix Web 前端常见 80/443；脚本执行 API（script.execute）需要认证、脚本配置与主机/用户权限；"
        "system.run 等 Item 键依赖 Zabbix agent 的 EnableRemoteCommands/UserParameter 等配置；"
        "不同大版本 API 参数与认证流程（session/token）存在差异。"
    )
    prerequisites_list = [
        "Zabbix Web 前端/API 可达；认证方式与角色权限由用户确认。",
        "script.execute 需要在 Zabbix 中预置脚本并具备执行权限；{SCRIPT_ID}、{HOST_ID} 由用户替换。",
        "system.run 等 Item 键依赖 agent 配置，不能仅凭版本假定可用。",
    ]
    limitations_text = (
        "仅提供 HTTP 路径与 JSON 请求体骨架，不发送请求、不执行脚本、不提供 Zabbix 利用链。"
        "脚本类型（custom script、SSH、Telnet、IPMI 等）与权限模型会改变请求要求。"
    )
    sandbox_text = (
        "Zabbix server 执行脚本的权限受脚本配置、用户角色与前端认证保护；"
        "agent 侧 EnableRemoteCommands 默认通常关闭（版本/配置相关）；"
        "本工具只描述条件，不判断目标是否满足。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "zabbix", "script.execute API", "5.x/6.x/7.x 参数与认证流程有差异",
            ("已认证", "用户角色允许执行脚本", "脚本已配置且 hostid 有效"),
            "仅骨架；不提供脚本内容或完整利用链。",
        ),
        VersionNote(
            "zabbix", "system.run 等 Item 键", "取决于 agent 版本与配置",
            ("Zabbix agent 配置允许远程命令", "UserParameter/EnableRemoteCommands 条件满足"),
            "仅知识提示；不发送 Item 请求。",
        ),
        VersionNote(
            "zabbix", "认证与会话", "API token 在较新版本可用；旧版使用 session",
            ("凭据或 token 由用户提供",),
            "不判定目标认证方式。",
        ),
        VersionNote(
            "zabbix", "Web 前端 GET /", "随版本/前端配置变化",
            ("Web 前端可达",),
            "仅探测路径骨架；不需要发送请求。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /",
            "当前服务为 Zabbix；请使用 Web/API 路径骨架，如 GET / 或 script.execute。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /",
            "当前服务为 Zabbix；没有 db.* shell，改用 Zabbix Web/API 骨架。",
        ),
    ]


SERVICE = ZabbixService()
