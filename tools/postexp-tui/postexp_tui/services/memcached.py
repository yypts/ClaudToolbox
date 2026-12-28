"""Memcached service profile."""
from __future__ import annotations

from ..models import VersionNote
from .base import ListedService


class MemcachedService(ListedService):
    id = "memcached"
    name = "Memcached"
    default_port = 11211
    auth_modes = ["无认证（默认）", "SASL 凭据占位（服务端启用 SASL 时）"]
    summary = "内存缓存服务；文本协议以读写、枚举为主，本身不提供命令执行或写文件能力。"
    probe_list = ["stats", "stats items", "stats cachedump {SLAB} {LIMIT}"]
    exec_list = []
    write_list = ["memcached-write-note"]
    persistence_list = []
    version_text = (
        "stats / stats items / get / set 等文本协议在 1.x 长期存在；SASL 认证需服务端编译并启用；"
        "stats cachedump 的可用性与输出受版本、slab 管理与权限影响。"
    )
    prerequisites_list = [
        "文本协议可达（TCP/Unix socket 视部署）；SASL 开启时需凭据。",
        "cachedump 仅枚举已分配 slab 中的键，受版本与 LRU 状态影响。",
        "本服务没有直接命令执行向量；应用层消费缓存内容属于另一层问题。",
    ]
    limitations_text = (
        "仅提供读取、写入与统计骨架；不提供命令执行、写文件或持久化利用链。"
        "不发送任何缓存命令，不枚举真实键，不构造 SSRF/反序列化载荷。"
    )
    sandbox_text = (
        "无内置脚本沙箱；主要限制来自网络暴露面、SASL、slab 内存管理与最大键值长度。"
        "写文件通常需要上层应用或 SSRF 等其它条件，本工具只给知识提示。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]
    version_rows = [
        VersionNote(
            "memcached", "stats / stats items", "1.x 通用",
            ("文本协议端口可达",),
            "只读统计；不包含真实键值。",
        ),
        VersionNote(
            "memcached", "stats cachedump", "随版本与 slab 状态变化",
            ("对应 slab class 存在已分配条目", "部分版本禁用或限制 cachedump"),
            "仅骨架；输出取决于运行状态。",
        ),
        VersionNote(
            "memcached", "SASL 认证", "取决于编译与启动参数",
            ("服务端启用 SASL", "用户名/密码由用户提供"),
            "仅认证上下文说明；本工具不进行认证。",
        ),
        VersionNote(
            "memcached", "写文件能力", "不适用",
            ("Memcached 本身不写文件",),
            "所谓写文件通常需 SSRF 或应用层配合；仅知识提示。",
        ),
    ]


SERVICE = MemcachedService()
