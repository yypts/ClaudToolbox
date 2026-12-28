"""Docker Engine API service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class DockerAPIService(ListedService):
    id = "docker_api"
    name = "Docker API"
    default_port = 2375
    auth_modes = [
        "无认证（2375/tcp 或未保护的 Unix socket）",
        "TLS 客户端证书（2376/tcp，凭据占位）",
        "Unix socket 文件权限（本地上下文）",
    ]
    summary = "Docker Engine HTTP API；容器/镜像枚举与容器创建、exec 的 API 骨架。"
    probe_list = ["GET /version", "GET /containers/json", "GET /images/json"]
    exec_list = ["docker-create", "docker-exec"]
    write_list = []
    persistence_list = ["docker-mount-note"]
    version_text = (
        "Docker Engine API 版本随 Docker 版本变化，/version 可确认 API 版本（本工具不发送）；"
        "未授权访问取决于 daemon 监听地址与 TLS 配置；容器挂载宿主机路径的权限取决于 daemon 运行身份与配置。"
    )
    prerequisites_list = [
        "Docker API 可达；是否启用 TLS 与认证由用户在授权环境确认。",
        "创建/exec 容器需要 API 允许与相应权限；只读枚举与写操作权限不同。",
        "挂载宿主机路径需 daemon 权限与目标路径条件，本工具不提供路径或逃逸实现。",
    ]
    limitations_text = (
        "仅给出 HTTP 方法、路径与 JSON 请求体骨架，不发送请求、不创建容器、不提供容器逃逸或镜像内容。"
        "容器创建/挂载成功与否取决于 Engine 配置、镜像、挂载权限与宿主策略。"
    )
    sandbox_text = (
        "Docker daemon 通常以 root 运行，能挂载宿主机路径时影响面大；但 seccomp、AppArmor、userns、只读挂载与 daemon 配置都会限制。"
        "2375 明文 API 暴露与 2376 TLS 配置不同；/var/run/docker.sock 暴露属于本地权限边界。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "docker_api", "Docker Engine API 版本", "随 Docker 版本变化",
            ("API 可达", "认证方式与 TLS 由 daemon 配置决定"),
            "仅骨架；版本差异以授权环境 /version 为准，本工具不探测。",
        ),
        VersionNote(
            "docker_api", "未授权 API 访问", "监听 2375/tcp 且无 TLS 防护时",
            ("daemon 配置决定暴露面",),
            "仅知识提示；不扫描端口、不判断目标是否未授权。",
        ),
        VersionNote(
            "docker_api", "POST /containers/create", "API v1.x+，字段随版本扩展",
            ("具有创建容器权限", "镜像在本机可拉取或已存在", "挂载配置被 daemon 接受"),
            "不提供镜像、真实命令或宿主机路径。",
        ),
        VersionNote(
            "docker_api", "POST /containers/{ID}/exec", "API v1.x+",
            ("容器存在", "daemon 允许 exec", "容器内 shell/可执行文件可用"),
            "仅 JSON 骨架；不提供命令或交互式会话实现。",
        ),
        VersionNote(
            "docker_api", "挂载宿主机路径", "取决于 daemon 与内核安全配置",
            ("创建容器时配置挂载", "宿主机路径存在且权限允许"),
            "不提供容器逃逸实现；仅知识提示。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*GET\s+/_cluster/health",
            "Elasticsearch API 语法",
            "GET /version",
            "当前服务为 Docker API；请使用 /version、/containers/json 等 Engine API 路径。",
        ),
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /version",
            "当前服务为 Docker API；该服务使用 HTTP API 骨架，不使用 Redis 命令。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /containers/json",
            "当前服务为 Docker API；没有 db.* shell，改用容器枚举 API 骨架。",
        ),
    ]


SERVICE = DockerAPIService()
