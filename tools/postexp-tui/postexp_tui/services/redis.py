"""Redis service profile."""
from __future__ import annotations

from ..models import CompatHint, VersionNote
from .base import ListedService


class RedisService(ListedService):
    id = "redis"
    name = "Redis"
    default_port = 6379
    auth_modes = [
        "无认证（未设置 requirepass 且 protected-mode 关闭/受限）",
        "弱口令 / requirepass",
        "凭据占位（AUTH 由用户在授权环境完成）",
    ]
    summary = "内存键值服务；命令面广，版本与配置开关（rename-command / ACL / protected-mode / enable-module-command）决定骨架可用性。"

    probe_list = [
        "INFO",
        "CONFIG GET *",
        "MODULE LIST",
        "ACL LIST",
        "CLIENT LIST",
        "ROLE",
        "CLUSTER INFO",
        "KEYS {PATTERN}",
        "SLOWLOG GET {N}",
    ]
    exec_list = [
        "redis-eval",
        "redis-evalsha",
        "redis-eval-ro",
        "redis-script-load",
        "redis-replicaof",
        "redis-replicaof-noone",
        "redis-masterauth",
        "redis-module-load",
        "redis-module-loadex",
    ]
    write_list = [
        "redis-write-cron",
        "redis-write-cron-d",
        "redis-write-ssh",
        "redis-write-webshell",
        "redis-write-php-session",
        "redis-write-authorized-keys-root",
        "redis-write-authorized-keys-user",
        "redis-write-rdb-note",
        "redis-write-dbfilename-note",
        "redis-write-protected-mode",
        "redis-config-set-dir",
        "redis-config-set-dbfilename",
    ]
    persistence_list = [
        "redis-ssh-persist",
        "redis-cron-persist",
        "redis-webshell-persist",
        "redis-config-rewrite-persist",
        "redis-acl-persist-note",
        "redis-config-set-appendonly",
        "redis-config-rewrite",
        "redis-save",
        "redis-bgsave",
    ]

    version_text = (
        "EVAL 2.6+；MODULE LOAD 4.0+；MODULE LOADEX 7.0+；ACL 6.0+；"
        "protected-mode 3.2+；EVAL_RO 7.0+。DEBUG 默认禁用情况随版本与配置变化；"
        "enable-module-command / enable-debug-command / rename-command / ACL 会改变可用性；"
        "dbfilename 路径或扩展名校验随版本而异；Lua 沙箱与 CVE-2022-0543 依赖打包环境。"
    )
    prerequisites_list = [
        "目标服务可达、认证方式与权限由用户在授权环境中确认；本工具不连接目标。",
        "CONFIG / MODULE / EVAL / REPLICAOF / DEBUG 等命令可能被 rename-command 或 ACL 禁用。",
        "写文件向量要求 Redis 进程对目标目录有权限，并能被 Redis 的 RDB 保存机制接受。",
        "主从复制、模块加载、Lua 沙箱逃逸仅提供骨架与知识提示，不提供完整利用链。",
    ]
    limitations_text = (
        "仅构造命令/占位符骨架，不发送命令，不探测版本，不建立主从连接。"
        "不提供恶意主节点、恶意模块、webshell 内容、cron 行内容或可用 SSH 公钥；"
        "不保证骨架在目标配置下成功，写文件/主从/模块场景高度依赖版本、权限与配置。"
    )
    sandbox_text = (
        "Lua 默认沙箱限制 os/io/package 等能力；部分 Debian 系打包环境曾受 CVE-2022-0543 影响（仅知识提示）。"
        "MODULE LOAD 需 enable-module-command yes 与相应版本；DEBUG 受 enable-debug-command 与 ACL 影响；"
        "protected-mode yes 时未授权访问受限；dbfilename 可能校验路径分隔符或扩展名。"
    )
    keyword_list = ["cmd", "exec", "system", "popen", "bash", "sh", "curl", "wget"]

    version_rows = [
        VersionNote(
            "redis", "EVAL / EVALSHA（Lua 脚本）", "EVAL 2.6+",
            ("EVAL 未被 rename-command/ACL 禁用", "Lua 沙箱允许脚本所需能力（版本与打包环境相关）"),
            "仅骨架；不提供 Lua 载荷；CVE-2022-0543 仅作环境依赖提示。",
        ),
        VersionNote(
            "redis", "MODULE LOAD", "4.0+",
            ("enable-module-command yes（版本/配置相关）", "模块文件需已在目标或可写路径，由用户自备"),
            "不提供模块文件、编译或分发；不构造完整加载链。",
        ),
        VersionNote(
            "redis", "MODULE LOADEX", "7.0+",
            ("MODULE 命令未被禁用", "模块文件与 CONFIG 参数由用户提供"),
            "仅骨架；模块加载成功与否取决于版本、架构与配置。",
        ),
        VersionNote(
            "redis", "ACL（ACL LIST / ACL SAVE）", "6.0+",
            ("当前用户具备 ACL 管理或读取权限", "aclfile 配置决定 ACL SAVE 是否可写回"),
            "ACL 规则可能限制命令与键空间；ACL SAVE 结果取决于 aclfile。",
        ),
        VersionNote(
            "redis", "EVAL_RO", "7.0+",
            ("只读 Lua 脚本上下文", "EVAL 命令未被禁用"),
            "只读变体不允许写命令；仅骨架。",
        ),
        VersionNote(
            "redis", "protected-mode", "3.2+",
            ("protected-mode yes 且无密码时限制非回环未授权访问",),
            "仅上下文提示；是否能未授权访问由用户在授权环境自行确认。",
        ),
        VersionNote(
            "redis", "enable-module-command / enable-debug-command", "版本与配置相关",
            ("配置项存在性与默认值随版本/打包变化",),
            "不能仅凭版本假定命令可用；只显示为前置条件提示。",
        ),
        VersionNote(
            "redis", "dbfilename 与 RDB 写文件", "2.6+（校验规则随版本变化）",
            ("CONFIG SET dir / dbfilename 未被禁用", "Redis 进程对目录有写权限", "dbfilename 不含被禁止的路径分隔符/扩展名"),
            "Redis 保存的 RDB 会带格式头；纯文本写入需要内容格式被接受，工具不保证写入结果。",
        ),
        VersionNote(
            "redis", "REPLICAOF / SLAVEOF", "REPLICAOF 5.0+；旧版为 SLAVEOF 别名",
            ("CONFIG/REPLICAOF 未被禁用（视用途）", "目标可出站连接用户自建主节点"),
            "仅骨架与提示；不构造恶意主节点，不发起连接。",
        ),
        VersionNote(
            "redis", "Lua 沙箱 / CVE-2022-0543", "受 Debian 系打包与补丁状态影响",
            ("仅特定打包环境与未修补版本相关",),
            "仅知识提示；本工具不提供沙箱逃逸载荷或步骤。",
        ),
        VersionNote(
            "redis", "DEBUG 命令", "默认禁用情况随版本/配置变化",
            ("enable-debug-command 或本地配置允许",),
            "不同版本默认策略不同；仅骨架，不保证可用。",
        ),
    ]
    compat_rows = [
        CompatHint(
            r"db\.eval\(",
            "MongoDB db.eval( 语法",
            'EVAL "{LUA_CODE}" {NUMKEYS} {KEYS} {ARGS}',
            "当前服务为 Redis；MongoDB 的 db.eval( 不可用，可改用 Redis Lua 的 EVAL 骨架（语义不等价）。",
        ),
        CompatHint(
            r"db\.version\(",
            "MongoDB db.version() 语法",
            "INFO",
            "当前服务为 Redis；版本信息在 INFO 的 server 段，直接用 INFO 骨架。",
        ),
        CompatHint(
            r"db\.adminCommand\(",
            "MongoDB db.adminCommand() 语法",
            "CONFIG GET *",
            "当前服务为 Redis；没有 adminCommand，可先用配置枚举骨架。",
        ),
        CompatHint(
            r"db\.[A-Za-z_][A-Za-z0-9_]*\.find\(",
            "MongoDB find() 语法",
            "SCAN {CURSOR} MATCH {PATTERN} COUNT {N}",
            "当前服务为 Redis；键枚举可使用 SCAN 骨架，避免直接使用 KEYS。",
        ),
        CompatHint(
            r"GET\s+/_cluster/health",
            "Elasticsearch 集群健康 API",
            "INFO",
            "当前服务为 Redis；INFO 可查看复制与集群相关状态。",
        ),
    ]


SERVICE = RedisService()
