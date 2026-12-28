"""Jenkins vectors (4)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "jenkins"
    return vector(*args, **kwargs)


CONSOLE = (
    "POST /scriptText\n"
    "Content-Type: application/x-www-form-urlencoded\n\n"
    "script={GROOVY_CODE}"
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "jenkins-version", "登录页探测", "probe", "GET /login",
            category="Jenkins · 探测",
            description="访问登录页的路径骨架；版本与安全响应头需在授权环境的响应中观察，本工具不发送请求。",
            prerequisites=["Jenkins Web 可达"],
            version_notes="登录页路径长期存在；版本信息呈现方式随版本变化。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "jenkins-script-console", "脚本控制台骨架", "command", CONSOLE,
            category="Jenkins · 命令执行骨架",
            description="脚本控制台 POST /scriptText 的路径与表单字段骨架；{GROOVY_CODE} 为占位符，不提供 Groovy 载荷。需要管理员权限与脚本控制台启用。",
            injection_use="在授权 Jenkins 环境中验证脚本控制台权限与 CSRF 条件；不执行脚本。",
            prerequisites=["管理员权限/Overall/Administer", "脚本控制台未被禁用", "视配置提供 CSRF crumb 与会话 Cookie（本骨架未包含）"],
            version_notes="脚本控制台长期存在但权限要求高；Groovy 沙箱与插件 API 随版本/插件变化。",
            risk_note="仅骨架；不提供 Groovy 脚本、管理员绕过或完整利用链。",
            placeholder_names=["GROOVY_CODE"], priority=2.6,
        ),
        V(
            "jenkins-build", "构建触发骨架", "command", "POST /job/{JOB}/build",
            category="Jenkins · 命令执行骨架",
            description="触发任务构建的路径骨架；{JOB} 由用户替换。",
            injection_use="在授权环境中确认构建权限；不触发真实构建。",
            prerequisites=["任务 {JOB} 存在", "当前身份具有 Job/Build 权限或任务配置了 token"],
            version_notes="触发方式随认证/CSRF 配置变化；部分任务需要 POST token 参数。",
            risk_note="仅骨架；不触发构建。",
            placeholder_names=["JOB"], priority=1.2,
        ),
        V(
            "jenkins-groovy-note", "Groovy 沙箱提示", "command", "",
            category="Jenkins · 限制提示",
            description="知识提示：脚本控制台需要管理员权限；Jenkins 的 Groovy 沙箱、插件安全与脚本审批机制随版本/插件变化；本工具不提供 Groovy 载荷或绕过。",
            prerequisites=["权限与插件配置决定"],
            version_notes="随 Jenkins 版本与插件变化。",
            risk_note="仅知识提示。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
