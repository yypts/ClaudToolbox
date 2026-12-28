"""Docker Engine API vectors (6)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "docker_api"
    return vector(*args, **kwargs)


DOCKER_CREATE = (
    "POST /containers/create\n"
    "Content-Type: application/json\n\n"
    '{"Image":"{IMAGE}","Cmd":["{CMD}"],"HostConfig":{"Binds":["{MOUNT}"]}}'
)
DOCKER_EXEC = (
    "POST /containers/{ID}/exec\n"
    "Content-Type: application/json\n\n"
    '{"AttachStdin":false,"Tty":true,"Cmd":["{CMD}"]}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "docker-version", "Docker API 版本探测", "probe", "GET /version",
            category="Docker API · 探测",
            description="读取 Docker Engine API 版本与运行信息的路径骨架。",
            prerequisites=["Docker API 可达", "认证/TLS 方式由部署决定"],
            version_notes="API 版本随 Docker 版本变化；本工具不发送请求。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "docker-containers", "容器枚举", "probe", "GET /containers/json",
            category="Docker API · 探测",
            description="列出容器的 API 路径骨架（可通过查询参数过滤，本工具不添加额外参数）。",
            prerequisites=["Docker API 可达", "读取权限"],
            version_notes="接口长期存在，响应字段随 API 版本扩展。",
            risk_note="只读骨架；不发送请求。", priority=1.8,
        ),
        V(
            "docker-images", "镜像枚举", "probe", "GET /images/json",
            category="Docker API · 探测",
            description="列出本地镜像的 API 路径骨架。",
            prerequisites=["Docker API 可达", "读取权限"],
            version_notes="接口长期存在，字段随 API 版本扩展。",
            risk_note="只读骨架；不发送请求。", priority=1.2,
        ),
        V(
            "docker-create", "容器创建骨架", "command", DOCKER_CREATE,
            category="Docker API · 命令执行骨架",
            description="POST /containers/create 与最小 JSON 请求体骨架：{\"Image\":\"{IMAGE}\",\"Cmd\":[\"{CMD}\"],\"HostConfig\":{\"Binds\":[\"{MOUNT}\"]}}；占位符由用户替换。",
            injection_use="在授权 Docker API 环境中验证容器创建与挂载条件；本工具不创建容器。",
            prerequisites=["Docker API 可达且具备创建容器权限", "镜像 {IMAGE} 在目标可获取或已存在", "挂载 {MOUNT} 需 daemon 权限与宿主机路径条件"],
            version_notes="创建容器 API 随 Engine API 版本扩展；建议对照目标 /version 的 API 版本（本工具不探测）。",
            risk_note="仅骨架；不提供镜像、真实命令或宿主机路径，不提供容器逃逸实现。",
            placeholder_names=["IMAGE", "CMD", "MOUNT"], priority=2.6,
        ),
        V(
            "docker-exec", "容器 exec 骨架", "command", DOCKER_EXEC,
            category="Docker API · 命令执行骨架",
            description="在已有容器中创建 exec 实例的 API 骨架；{ID} 与 {CMD} 由用户替换，启动 exec 需要另行调用 start 接口（本骨架只覆盖创建 exec）。",
            injection_use="在授权环境中验证容器 exec 权限与条件。",
            prerequisites=["容器 {ID} 存在", "daemon 允许 exec", "容器内存在可用可执行文件"],
            version_notes="exec API 长期存在；启动 exec 的接口与交互方式随 API 版本/客户端而变。",
            risk_note="仅骨架；不执行命令、不建立交互会话、不提供容器逃逸实现。",
            placeholder_names=["ID", "CMD"], priority=2.0,
        ),
        V(
            "docker-mount-note", "宿主机挂载提示", "command", "",
            category="Docker API · 限制提示",
            description="知识提示：容器创建时可配置宿主机路径挂载（如 Binds/Volumes），实际权限取决于 Docker daemon 运行身份、TLS/认证、userns 与安全配置；本工具不提供宿主机路径或逃逸实现。",
            injection_use="仅作为挂载条件与权限边界提示。",
            prerequisites=["daemon 权限与宿主机路径条件满足"],
            version_notes="挂载字段与默认行为随 Docker/Engine API 版本变化。",
            risk_note="仅知识提示；不构造容器逃逸或横向利用链。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
