"""Built-in object-chain registry."""

from __future__ import annotations

from .base import chain
from . import (
    ejs,
    erb,
    freemarker,
    jinja2,
    mako,
    ognl,
    spel,
    smarty,
    thymeleaf,
    twig,
    velocity,
)

CHAIN_CATEGORY_LABELS: dict[str, str] = {
    "rce": "命令执行",
    "file_read": "文件读取",
    "class_load": "类加载/实例化",
    "static_call": "静态方法调用",
    "sandbox_bypass": "沙箱/过滤绕过",
    "info_leak": "信息泄露/指纹",
}
CHAIN_CATEGORY_ORDER: tuple[str, ...] = tuple(CHAIN_CATEGORY_LABELS)

_MODULES = (jinja2, twig, smarty, freemarker, velocity, spel, ognl, thymeleaf, mako, erb, ejs)
BUILTIN_CHAINS = tuple(item for module in _MODULES for item in module.CHAINS)

__all__ = [
    "BUILTIN_CHAINS",
    "CHAIN_CATEGORY_LABELS",
    "CHAIN_CATEGORY_ORDER",
    "chain",
]
