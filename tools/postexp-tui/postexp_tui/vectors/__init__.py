"""Vector plugin package: one module per service."""
from __future__ import annotations

from ..models import VectorPreset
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


def all_vectors() -> list[VectorPreset]:
    result: list[VectorPreset] = []
    for module in _MODULES:
        result.extend(module.get_vectors())
    return result


VECTORS = all_vectors()
__all__ = ["all_vectors", "VECTORS"]
