"""Jenkins service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class JenkinsService(ListedService):
    id = "jenkins"
    name = "Jenkins"
    default_port = 8080
    auth_modes = [
        "匿名可读（视安全配置与授权策略）",
        "账号 + API Token（凭据占位）",
        "管理员会话（脚本控制台需要管理员权限）",
    ]
    summary = "持续集成服务器；脚本控制台与任务触发 API 骨架，通常需要管理员或任务权限。"
    probe_list = ["GET /login"]
    exec_list = ["jenkins-script-console"]
    write_list = []
    persistence_list = []
    version_text = (
        "Jenkins 版本与插件组合决定脚本控制台、API 与授权策略；脚本控制台默认存在但需要管理员权限；"
        "Groovy 沙箱与插件提供的 API 随版本/插件变化；构建触发权限取决于任务配置。"
    )
    prerequisites_list = [
        "Jenkins Web/API 可达；认证方式（匿名、账号、API Token）由用户在授权环境确认。",
        "POST /scriptText 需要管理员与脚本控制台启用；POST /job/{JOB}/build 需任务构建权限。",
        "本工具不提供 Groovy 载荷，也不构造完整利用链。",
    ]
    limitations_text = (
        "仅提供 HTTP 路径与表单骨架，不发送请求、不执行 Groovy、不触发构建、不提供管理员绕过或插件利用载荷。"
        "脚本控制台的成功与否取决于认证、授权策略、CSRF 设置与插件版本。"
    )
    sandbox_text = (
        "Jenkins 使用基于 Matrix-based 或旧式授权策略；脚本控制台需 Overall/Administer；"
        "Groovy 沙箱与插件 API 受版本影响；CSRF 保护可能要求 crumb；仅知识提示。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "jenkins", "POST /scriptText 脚本控制台", "Jenkins 长期提供；权限随授权策略",
            ("管理员权限", "脚本控制台未禁用", "必要时提供 CSRF crumb 与会话"),
            "不提供 Groovy 载荷；仅表单骨架。",
        ),
        VersionNote(
            "jenkins", "Groovy 沙箱", "随插件与版本变化",
            ("脚本安全插件/沙箱配置", "管理员脚本控制台通常不受普通沙箱限制"),
            "仅知识提示；不构造沙箱逃逸。",
        ),
        VersionNote(
            "jenkins", "POST /job/{JOB}/build", "Jenkins 长期提供",
            ("任务存在", "当前身份具有 Job/Build 权限或配置了 token"),
            "仅骨架；不触发真实构建。",
        ),
        VersionNote(
            "jenkins", "GET /login", "Jenkins 长期提供",
            ("Web 前端可达",),
            "版本/安全头需在响应中观察；本工具不发送请求。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /login",
            "当前服务为 Jenkins；请使用 HTTP 路径骨架，如 GET /login、POST /scriptText。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /login",
            "当前服务为 Jenkins；没有 db.* shell，改用 Jenkins HTTP API 骨架。",
        ),
    ]


SERVICE = JenkinsService()
