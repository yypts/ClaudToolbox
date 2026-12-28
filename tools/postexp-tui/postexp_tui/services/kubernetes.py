"""Kubernetes API service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class KubernetesService(ListedService):
    id = "kubernetes"
    name = "Kubernetes API"
    default_port = 6443
    auth_modes = [
        "匿名/未授权（极少数错误配置）",
        "Bearer Token（凭据占位，如 ServiceAccount token）",
        "客户端证书 / OIDC（凭据占位）",
    ]
    summary = "Kubernetes API Server；探测与 Pod 创建/exec 的 API 骨架，权限由 RBAC 与准入控制决定。"
    probe_list = ["GET /version", "GET /api/v1/pods"]
    exec_list = ["k8s-pod-create", "k8s-exec"]
    write_list = []
    persistence_list = ["k8s-sa-token-note"]
    version_text = (
        "API 版本与可用资源随 Kubernetes 版本变化（/version 可确认，本工具不发送）；"
        "Pod 创建/exec 受 RBAC、PodSecurity Admission、NetworkPolicy 等约束；"
        "ServiceAccount token 的自动挂载与有效期随版本/配置变化。"
    )
    prerequisites_list = [
        "Kubernetes API 可达；是否允许匿名访问与认证方式由用户在授权环境确认。",
        "创建 Pod 或 exec 需要相应 RBAC 权限；命名空间与准入策略可能拒绝请求。",
        "挂载宿主机路径或使用特权字段受 PodSecurity 限制，本工具不提供逃逸实现。",
    ]
    limitations_text = (
        "仅提供 API 路径与 JSON 骨架，不发送请求、不读取 token、不创建 Pod、不提供集群横向或逃逸实现。"
        "JSON 字段为最小示例占位，真实 API 可能需要 namespace、resourceVersion、securityContext 等字段。"
    )
    sandbox_text = (
        "PodSecurity（privileged/baseline/restricted）与准入控制会限制 hostPath、特权容器、hostNetwork 等；"
        "ServiceAccount token 通常挂载于 Pod 内固定路径并受 automountServiceAccountToken 控制；"
        "RBAC 决定 List/Create/Exec 等动词。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "kubernetes", "GET /version 与 /api/v1/pods", "API 版本随 Kubernetes 版本变化",
            ("API Server 可达", "认证/匿名策略由集群配置决定"),
            "仅骨架；版本与资源可用性以授权环境为准。",
        ),
        VersionNote(
            "kubernetes", "Pod 创建", "v1 Pod API；字段随版本扩展",
            ("RBAC 允许 pods/create", "准入控制允许镜像、挂载与安全字段", "命名空间存在"),
            "不提供镜像、宿主机路径或逃逸配置。",
        ),
        VersionNote(
            "kubernetes", "Pod exec", "v1 subresource /exec（WebSocket/SPDY）",
            ("RBAC 允许 pods/exec", "容器存在且命令可用"),
            "仅路径与参数骨架；不实现 WebSocket 会话。",
        ),
        VersionNote(
            "kubernetes", "ServiceAccount token 挂载", "随版本与配置变化（automount 开关/投射卷）",
            ("Pod 使用 ServiceAccount", "automountServiceAccountToken 未关闭", "RBAC 授予相应权限"),
            "仅知识提示；本工具不读取 token 或路径内容。",
        ),
        VersionNote(
            "kubernetes", "PodSecurity / 准入控制", "1.25+ 默认启用 PodSecurity Admission（视集群）",
            ("命名空间标签与集群策略决定",),
            "特权字段与 hostPath 可能被拒绝；不提供绕过。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"^\s*GET\s+/version\s*$",
            "Docker API 版本探测路径",
            "GET /version",
            "Docker API 与 Kubernetes API 都使用 GET /version；当前服务为 Kubernetes，按本服务上下文使用。",
            ),
        CompatHint(
            r"^\s*(?:INFO|EVAL|CONFIG\s+GET)\b",
            "Redis 命令语法",
            "GET /api/v1/pods",
            "当前服务为 Kubernetes API；该服务使用 REST 路径骨架，不使用 Redis 命令。",
        ),
        CompatHint(
            r"^\s*db\.",
            "MongoDB shell 语法",
            "GET /api/v1/pods",
            "当前服务为 Kubernetes API；没有 db.* shell，改用 Pod 枚举 API 骨架。",
        ),
    ]


SERVICE = KubernetesService()
