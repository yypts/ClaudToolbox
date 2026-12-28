"""Kubernetes API vectors (5)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "kubernetes"
    return vector(*args, **kwargs)


POD_CREATE = (
    "POST /api/v1/namespaces/{NS}/pods\n"
    "Content-Type: application/json\n\n"
    '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"{POD}"},'
    '"spec":{"containers":[{"name":"app","image":"{IMAGE}","command":["{CMD}"],'
    '"volumeMounts":[{"name":"host","mountPath":"{MOUNT}"}]}],'
    '"volumes":[{"name":"host","hostPath":{"path":"{MOUNT}"}}]}}'
)
POD_EXEC = (
    "POST /api/v1/namespaces/{NS}/pods/{POD}/exec"
    "?container={CONTAINER}&command={CMD}&stdout=true&stderr=true"
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "k8s-version", "Kubernetes API 版本探测", "probe", "GET /version",
            category="Kubernetes API · 探测",
            description="读取 API Server 版本信息的 REST 路径骨架。",
            prerequisites=["Kubernetes API 可达", "认证/匿名策略由集群决定"],
            version_notes="API 版本与资源版本随 Kubernetes 版本变化。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "k8s-pods", "Pod 枚举", "probe", "GET /api/v1/pods",
            category="Kubernetes API · 探测",
            description="列出 Pod 的 REST 路径骨架（跨命名空间列举权限取决于 RBAC）。",
            prerequisites=["API 可达", "RBAC 允许 list pods"],
            version_notes="v1 Pod API 长期存在；响应字段随版本扩展。",
            risk_note="只读骨架；不发送请求。", priority=1.8,
        ),
        V(
            "k8s-pod-create", "Pod 创建骨架", "command", POD_CREATE,
            category="Kubernetes API · 命令执行骨架",
            description="创建 Pod 的最小 JSON 骨架：包含 {NS}、{POD}、{IMAGE}、{CMD}、{MOUNT} 占位符；仅示意字段，真实 API 可能需要更多字段。",
            injection_use="在授权集群中验证 Pod 创建与挂载条件；不创建真实 Pod。",
            prerequisites=["RBAC 允许 pods/create", "命名空间 {NS} 存在", "准入控制允许镜像、挂载与安全字段", "镜像 {IMAGE} 可拉取（用户确认）"],
            version_notes="Pod API 字段随 Kubernetes 版本扩展；PodSecurity/准入策略可能拒绝特权或 hostPath 字段。",
            risk_note="仅骨架；不提供镜像、宿主机路径、逃逸实现或集群横向载荷。",
            placeholder_names=["NS", "POD", "IMAGE", "CMD", "MOUNT"], priority=2.6,
        ),
        V(
            "k8s-exec", "Pod exec 骨架", "command", POD_EXEC,
            category="Kubernetes API · 命令执行骨架",
            description="Pod exec 子资源的路径与查询参数骨架；{NS}、{POD}、{CONTAINER}、{CMD} 由用户替换。真实 exec 通常经 WebSocket/SPDY 升级，本工具不实现。",
            injection_use="在授权环境中验证 exec 权限与路径参数。",
            prerequisites=["RBAC 允许 pods/exec", "Pod/容器存在", "容器内命令可用"],
            version_notes="exec 子资源自 v1 起提供；客户端传输协议随版本/工具变化。",
            risk_note="仅路径骨架；不建立会话、不执行命令。",
            placeholder_names=["NS", "POD", "CONTAINER", "CMD"], priority=2.0,
        ),
        V(
            "k8s-sa-token-note", "ServiceAccount Token 提示", "persistence", "",
            category="Kubernetes API · 限制提示",
            description="知识提示：Pod 内 ServiceAccount token 的挂载路径与可用权限取决于 automountServiceAccountToken、投射卷与 RBAC；本工具不读取 token 或集群凭据。",
            prerequisites=["Pod 使用 ServiceAccount", "automount 未关闭", "RBAC 授予相应权限"],
            version_notes="ServiceAccount token 的挂载与有效期机制随 Kubernetes 版本/配置变化。",
            risk_note="仅知识提示；不提供 token、路径读取或横向实现。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
