"""Core data model for the heap state model.

Every address is a *placeholder string*.  The tool never dereferences it.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Chunk:
    id: str
    addr: str
    size: int
    prev_size: int = 0
    data: bytes = b""
    in_use: bool = True
    bin: str | None = None
    bin_index: int | None = None
    fd: bytes | None = None
    bk: bytes | None = None
    fd_nextsize: bytes | None = None
    bk_nextsize: bytes | None = None
    tcache_key: bytes | None = None
    next_chunk_id: str | None = None
    prev_chunk_id: str | None = None
    notes: str = ""


@dataclass
class SimulatedAddress:
    id: str
    addr: str
    region: str
    size: int
    content: bytes = b""
    semantic: str = "unknown"
    writable: bool = True
    leakable: bool = False
    notes: str = ""


@dataclass
class HeapState:
    chunks: dict[str, Chunk] = field(default_factory=dict)
    tcache: dict[int, list[str]] = field(default_factory=dict)
    tcache_count: dict[int, int] = field(default_factory=dict)
    fastbin: dict[int, list[str]] = field(default_factory=dict)
    unsorted: list[str] = field(default_factory=list)
    small: dict[int, list[str]] = field(default_factory=dict)
    large: dict[int, list[str]] = field(default_factory=dict)
    top: str | None = None
    glibc_version: str = "2.31"
    arch: str = "x86_64"
    safe_linking: bool = False
    tcache_enabled: bool = True
    target_info: dict = field(default_factory=dict)
    simulated_addresses: list[SimulatedAddress] = field(default_factory=list)

    def sim_by_id(self, sim_id: str) -> SimulatedAddress | None:
        return next((s for s in self.simulated_addresses if s.id == sim_id), None)

    def chunk_list_sorted(self) -> list[Chunk]:
        from ..hexedit import parse_addr

        def key(chunk: Chunk) -> tuple[int, str]:
            value = parse_addr(chunk.addr)
            return (value if value is not None else 1 << 120, chunk.id)

        return sorted(self.chunks.values(), key=key)
