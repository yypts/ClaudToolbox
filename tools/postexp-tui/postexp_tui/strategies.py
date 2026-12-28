"""Built-in strategy presets (16).

A strategy is only an ordered list of preset ids.  Applying it fills the
working buffer and the chain, nothing is executed or sent.
"""
from __future__ import annotations

from .models import StrategyPreset


def builtin_strategies() -> list[StrategyPreset]:
    return [
        StrategyPreset(
            "strategy-redis-basic-probe", "Redis 基础探测",
            "初次确认：INFO → CONFIG GET * → MODULE LIST。",
            "redis", ("redis-info", "redis-config-get-all", "redis-module-list"),
            stage="probe",
            note="仅生成探测骨架；不连接目标。",
        ),
        StrategyPreset(
            "strategy-redis-write-file-basic", "Redis 写文件基础",
            "写文件前置：CONFIG SET dir → CONFIG SET dbfilename → SET → SAVE。",
            "redis", ("redis-config-set-dir", "redis-config-set-dbfilename", "redis-set", "redis-save"),
            stage="write",
            note="仅骨架；目录、文件名、内容由用户替换。",
        ),
        StrategyPreset(
            "strategy-redis-write-ssh", "Redis 写 SSH 公钥",
            "SSH 公钥写入链：redis-write-ssh（CONFIG SET dir → dbfilename authorized_keys → SET → SAVE）。",
            "redis", ("redis-write-ssh",),
            stage="write",
            note="不提供可用 SSH 公钥；需授权与目录写权限。",
        ),
        StrategyPreset(
            "strategy-redis-write-cron", "Redis 写 crontab",
            "计划任务写入链：redis-write-cron（目录、文件名、内容均为占位符）。",
            "redis", ("redis-write-cron",),
            stage="write",
            note="不提供真实 cron 行；需 cron 加载条件。",
        ),
        StrategyPreset(
            "strategy-redis-lua", "Redis Lua 骨架",
            "Lua 上下文：SCRIPT LOAD → EVALSHA。",
            "redis", ("redis-script-load", "redis-evalsha"),
            stage="command",
            note="不提供 Lua 载荷；沙箱与版本相关。",
        ),
        StrategyPreset(
            "strategy-redis-master-replica", "Redis 主从复制骨架",
            "主从场景：REPLICAOF → MASTERAUTH；恶意主节点由用户在授权环境自行准备，本工具不提供。",
            "redis", ("redis-replicaof", "redis-masterauth"),
            stage="replication",
            note="目标需可出站连接；不构造恶意主节点或完整利用链。",
        ),
        StrategyPreset(
            "strategy-redis-module-load", "Redis 模块加载骨架",
            "模块加载：MODULE LOAD 占位；模块文件需由用户准备。",
            "redis", ("redis-module-load",),
            stage="replication",
            note="需 MODULE 命令可用且 enable-module-command 等配置允许；不提供模块。",
        ),
        StrategyPreset(
            "strategy-mongo-probe", "MongoDB 探测链",
            "初次确认：db.version() → listDatabases。",
            "mongodb", ("mongo-version", "mongo-list-dbs"),
            stage="probe",
            note="仅 shell 语法骨架；不连接 MongoDB。",
        ),
        StrategyPreset(
            "strategy-es-probe", "Elasticsearch 探测链",
            "初次确认：_cluster/health → _nodes。",
            "elasticsearch", ("es-cluster-info", "es-nodes"),
            stage="probe",
            note="仅 REST 骨架；不发送 HTTP 请求。",
        ),
        StrategyPreset(
            "strategy-fcgi-param-inject", "FastCGI 参数注入链",
            "FastCGI 场景：PHP_VALUE → auto_prepend_file。",
            "fastcgi", ("fcgi-php-value", "fcgi-auto-prepend"),
            stage="command",
            note="只生成参数骨架；不构造 gopher 利用链。",
        ),
        StrategyPreset(
            "strategy-docker-probe", "Docker API 探测链",
            "Docker 场景：/version → /containers/json。",
            "docker_api", ("docker-version", "docker-containers"),
            stage="probe",
            note="仅 HTTP 路径骨架；不发送请求。",
        ),
        StrategyPreset(
            "strategy-k8s-probe", "Kubernetes 探测链",
            "K8s 场景：/version → /api/v1/pods。",
            "kubernetes", ("k8s-version", "k8s-pods"),
            stage="probe",
            note="仅 REST 骨架；不发送请求。",
        ),
        StrategyPreset(
            "strategy-jenkins-console", "Jenkins 脚本控制台链",
            "Jenkins 场景：POST /scriptText + script={GROOVY_CODE}。",
            "jenkins", ("jenkins-script-console",),
            stage="command",
            note="需管理员权限；不提供 Groovy 载荷。",
        ),
        StrategyPreset(
            "strategy-echo-chain", "回显链",
            "回显选择：直接回显 → 写文件回显 → 带外占位（仅骨架）。",
            "generic", ("echo-direct", "echo-write-file", "echo-http-callback"),
            stage="echo", echo_mode="none",
            note="应用后回显方式设为“无回显”以避免自动回显层重复；占位符由用户替换。",
        ),
        StrategyPreset(
            "strategy-persistence-chain", "持久化链",
            "cron / SSH / webshell 占位骨架。",
            "generic", ("persist-cron", "persist-ssh-key", "persist-webshell"),
            stage="persistence",
            note="不提供真实 cron 行、公钥或 webshell 内容。",
        ),
        StrategyPreset(
            "strategy-multi-service-probe", "多服务探测链",
            "服务未知时按顺序插入各服务探测骨架（Redis、Memcached、MongoDB、ES、Docker、K8s、Jenkins、Zabbix、Consul、etcd、RabbitMQ、Solr、CouchDB）。",
            "generic",
            (
                "redis-info", "memcached-stats", "mongo-version", "es-cluster-info",
                "docker-version", "k8s-version", "jenkins-version", "zabbix-version",
                "consul-agent-self", "etcd-version", "rabbitmq-overview",
                "solr-system-info", "couchdb-all-dbs",
            ),
            stage="probe",
            note="仅骨架；不自动判定服务类型或版本。",
        ),
    ]


STRATEGIES = builtin_strategies()
