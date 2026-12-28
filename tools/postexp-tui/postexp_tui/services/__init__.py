"""Service plugin package.

Each service lives in its own module and exposes a ``SERVICE`` instance.
"""
from __future__ import annotations

from . import (
    consul,
    couchdb,
    docker_api,
    elasticsearch,
    etcd,
    fastcgi,
    generic,
    jenkins,
    kubernetes,
    memcached,
    mongodb,
    rabbitmq,
    redis,
    solr,
    zabbix,
)

_MODULES = (
    redis, memcached, mongodb, elasticsearch, fastcgi, docker_api, kubernetes,
    jenkins, zabbix, consul, etcd, rabbitmq, solr, couchdb, generic,
)

ALL_SERVICES = [module.SERVICE for module in _MODULES]
__all__ = ["ALL_SERVICES"]
