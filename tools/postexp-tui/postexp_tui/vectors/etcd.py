"""etcd vectors (4)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "etcd"
    return vector(*args, **kwargs)


V2_PUT = (
    "PUT /v2/keys/{KEY}\n"
    "Content-Type: application/x-www-form-urlencoded\n\n"
    "value={VALUE}"
)
V3_PUT = (
    "POST /v3/kv/put\n"
    "Content-Type: application/json\n\n"
    '{"key":"{KEY_B64}","value":"{VALUE_B64}"}'
)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "etcd-version", "版本探测", "probe", "GET /version",
            category="etcd · 探测",
            description="读取 etcd 版本信息的路径骨架。",
            prerequisites=["etcd 客户端 API 可达"],
            version_notes="API 版本随 etcd 版本变化。",
            risk_note="只读骨架；不发送请求。", priority=2.0,
        ),
        V(
            "etcd-v2-get", "v2 读取键", "probe", "GET /v2/keys/{KEY}",
            category="etcd · 探测",
            description="etcd v2 API 读取键的路径骨架；需服务端启用 v2 API。",
            prerequisites=["v2 API 已启用（etcd 3.5+ 默认禁用/移除，视版本与参数）", "认证允许"],
            version_notes="v2 API 在 3.4 及以前可用；3.5+ 默认禁用/移除（视版本与启动参数）。",
            risk_note="只读骨架；不发送请求。",
            placeholder_names=["KEY"], priority=1.4,
        ),
        V(
            "etcd-v2-kv-put", "v2 写入 KV 骨架", "command", V2_PUT,
            category="etcd · 命令执行骨架",
            description="etcd v2 KV 写入表单骨架；{KEY}、{VALUE} 由用户替换。etcd 不执行系统命令。",
            injection_use="在授权环境中验证 v2 KV 写入权限。",
            prerequisites=["v2 API 已启用", "认证允许写操作", "键路径由用户确定"],
            version_notes="v2 API 在 3.5+ 默认禁用/移除（视版本与启动参数）。",
            risk_note="仅骨架；不写入真实键值；不保证上层消费。",
            placeholder_names=["KEY", "VALUE"], priority=2.2,
        ),
        V(
            "etcd-v3-kv-put", "v3 写入 KV 骨架", "command", V3_PUT,
            category="etcd · 命令执行骨架",
            description="etcd v3 gRPC-gateway 的 KV 写入 JSON 骨架；key/value 需 base64 编码，{KEY_B64}、{VALUE_B64} 为占位符。",
            injection_use="在授权环境中验证 v3 KV 写入权限。",
            prerequisites=["gRPC-gateway 可达或客户端支持 v3", "key/value 已由用户完成 base64 编码", "认证允许写操作"],
            version_notes="v3 API 自 etcd 3.0+；gRPC-gateway 路径与鉴权随部署变化。",
            risk_note="仅骨架；不发送请求、不写入真实键值。",
            placeholder_names=["KEY_B64", "VALUE_B64"], priority=2.0,
        ),
    ]


VECTORS = get_vectors()
