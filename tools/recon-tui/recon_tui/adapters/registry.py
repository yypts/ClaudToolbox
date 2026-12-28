"""适配器注册表：集中自检、按阶段/ID 访问。"""
from __future__ import annotations

from ..core.config import AppConfig
from .amass import AmassAdapter
from .base import ReconAdapter
from .dirsearch import DirsearchAdapter
from .ffuf import FfufAdapter
from .gau import GauAdapter
from .httpx_tool import HttpxAdapter
from .katana import KatanaAdapter
from .naabu import NaabuAdapter
from .subfinder import SubfinderAdapter
from .wafw00f import Wafw00fAdapter
from .whatweb import WhatwebAdapter

ADAPTER_CLASSES = [
    DirsearchAdapter,
    FfufAdapter,
    SubfinderAdapter,
    AmassAdapter,
    HttpxAdapter,
    NaabuAdapter,
    WhatwebAdapter,
    Wafw00fAdapter,
    GauAdapter,
    KatanaAdapter,
]


class AdapterRegistry:
    def __init__(self, app_cfg: AppConfig):
        self.app_cfg = app_cfg
        self.adapters: dict[str, ReconAdapter] = {cls.id: cls(app_cfg) for cls in ADAPTER_CLASSES}

    def get(self, adapter_id: str) -> ReconAdapter | None:
        return self.adapters.get(adapter_id)

    def all(self) -> list[ReconAdapter]:
        return list(self.adapters.values())

    def by_stage(self, stage: str) -> list[ReconAdapter]:
        return [a for a in self.adapters.values() if a.stage == stage]

    def refresh_all(self) -> dict[str, bool]:
        return {a.id: a.refresh() for a in self.adapters.values()}

    def availability(self) -> dict[str, bool]:
        return {a.id: a.available() for a in self.adapters.values()}

    def enhancement_adapters(self, stage: str) -> list[ReconAdapter]:
        return [a for a in self.by_stage(stage) if a.id not in {"dirsearch", "ffuf"}]
