"""Memcached vectors (6)."""
from __future__ import annotations

from ..factories import vector
from ..models import VectorPreset


def V(*args, **kwargs) -> VectorPreset:
    kwargs["service"] = "memcached"
    return vector(*args, **kwargs)


def get_vectors() -> list[VectorPreset]:
    return [
        V(
            "memcached-stats", "stats 服务统计", "probe", "stats",
            category="Memcached · 探测",
            description="读取 Memcached 运行统计（版本、连接、内存、命中情况等线索）。",
            prerequisites=["Memcached 文本协议端口可达", "SASL 开启时需凭据"],
            version_notes="stats 在 1.x 长期可用；字段随版本略有增减。",
            risk_note="只读骨架；不发送命令。", priority=2.0,
        ),
        V(
            "memcached-stats-items", "stats items 条目统计", "probe", "stats items",
            category="Memcached · 探测",
            description="按 slab class 查看条目统计，为 cachedump 提供前置信息。",
            prerequisites=["Memcached 文本协议端口可达"],
            version_notes="stats items 随版本与 slab 状态变化。",
            risk_note="只读骨架；不发送命令。", priority=1.2,
        ),
        V(
            "memcached-cachedump", "stats cachedump 键枚举", "probe", "stats cachedump {SLAB} {LIMIT}",
            category="Memcached · 探测",
            description="枚举指定 slab class 的键；{SLAB}、{LIMIT} 由用户替换。",
            prerequisites=["已知/枚举到的 slab class", "cachedump 在目标版本未被禁用", "受 LRU 与权限影响"],
            version_notes="cachedump 的可用性、输出与限制随版本变化。",
            risk_note="可能暴露键名；只读骨架，不发送命令。",
            placeholder_names=["SLAB", "LIMIT"], priority=1.0,
        ),
        V(
            "memcached-get", "get 读取键", "command", "get {KEY}",
            category="Memcached · 读写",
            description="读取单个缓存键的值；{KEY} 由用户替换。",
            prerequisites=["键存在（由用户确认）"],
            version_notes="get 在 1.x 长期可用。",
            risk_note="仅骨架；不读取真实缓存。",
            placeholder_names=["KEY"], priority=1.0,
        ),
        V(
            "memcached-set", "set 写入键值", "command", "set {KEY} {FLAGS} {EXPTIME} {BYTES}\\r\\n{VALUE}\\r\\n",
            category="Memcached · 读写",
            description="写入缓存条目的文本协议骨架；尾部 \\r\\n 以字面量显示，{KEY}/{FLAGS}/{EXPTIME}/{BYTES}/{VALUE} 均为占位符。",
            prerequisites=["Memcached 文本协议端口可达", "值长度与字节数占位 {BYTES} 必须与实际内容一致（由用户计算）"],
            version_notes="文本协议 set 长期可用；SASL 开启时需先认证（本骨架不含认证）。",
            risk_note="仅骨架；不发送数据；不提供缓存内容或载荷。",
            placeholder_names=["KEY", "FLAGS", "EXPTIME", "BYTES", "VALUE"], priority=1.5,
        ),
        V(
            "memcached-write-note", "写文件限制提示", "write", "",
            category="Memcached · 限制提示",
            description="知识提示：Memcached 本身不提供写文件能力；若出现写文件场景，通常需要配合 SSRF 或应用层逻辑，本工具不构造该类利用链。",
            prerequisites=["Memcached 本身不写文件"],
            version_notes="不适用。",
            risk_note="仅知识提示。", tags=["knowledge"],
        ),
    ]


VECTORS = get_vectors()
