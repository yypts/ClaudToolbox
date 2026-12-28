"""Explicit glibc feature table.

Only the nodes below are modelled.  Intermediate versions (2.30, 2.33, 2.36)
are accepted as thresholds where the feature difference is well known, and
2.36+ carry an explicit "not fully modelled" note.
"""

from __future__ import annotations

from dataclasses import dataclass

MIN_CHUNK = 0x20
TCACHE_MAX_CHUNK = 0x410
TCACHE_MAX_COUNT = 7
DEFAULT_GLOBAL_MAX_FAST = 0x80

SUPPORTED_VERSIONS: list[str] = [
    "2.23", "2.26", "2.27", "2.29", "2.31", "2.32", "2.33",
    "2.34", "2.35", "2.36", "2.37", "2.38", "2.39",
]

# The nodes required by the specification are marked; the rest are accepted
# for convenience with threshold semantics.
MODELLED_NODES: tuple[str, ...] = (
    "2.23", "2.26", "2.27", "2.29", "2.31", "2.32", "2.34", "2.35",
)


def version_tuple(version: str) -> tuple[int, ...]:
    """Parse '2.31' (or '2.31-0ubuntu9') into a comparable tuple."""
    cleaned = version.strip().lstrip("glibc-").lstrip("v")
    head = cleaned.split("-", 1)[0]
    parts: list[int] = []
    for piece in head.split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    if not parts:
        raise ValueError(f"unrecognised glibc version: {version!r}")
    while len(parts) < 2:
        parts.append(0)
    return tuple(parts)


@dataclass(frozen=True)
class GlibcFeatures:
    version: str
    vt: tuple[int, ...]
    has_tcache: bool
    tcache_key: bool
    safe_linking: bool
    malloc_hook: bool
    free_hook: bool
    realloc_hook: bool
    morecore: bool
    house_of_force: bool
    house_of_lore: bool
    unsorted_bin_attack: bool
    stdout_vtable_check: bool
    tcache_stashing: bool
    house_of_apple: bool
    tls_dtor_list: bool
    small_bin_attack: bool
    exit_funcs_pointer_guard: bool
    notes: str


def get_features(version: str) -> GlibcFeatures:
    vt = version_tuple(version)
    v = lambda major, minor: vt >= (major, minor)  # noqa: E731
    has_tcache = v(2, 26)
    hooks = not v(2, 34)
    notes = ""
    if v(2, 36):
        notes = "2.36–2.39 差异未完全建模，建议参考最新 how2heap；内部结构变化仅作提示。"
    elif v(2, 34):
        notes = "2.34+：__malloc_hook/__free_hook/__realloc_hook 与 __morecore 已移除；exit_funcs 需 pointer_guard；FSOP 转向 _IO_wfile_jumps。"
    elif v(2, 32):
        notes = "2.32+：safe-linking 引入，tcache/fastbin 的 fd 需 (pos >> 12) ^ target 编码；__free_hook 此时仍可用。"
    elif v(2, 31):
        notes = "2.31：tcache 取空后可从 unsorted/smallbin 补充；unsorted 分配增加大小匹配检查。"
    elif v(2, 29):
        notes = "2.29：引入 tcache_key；House of Force 失效；unsafe unlink 与 unsorted bin attack 检查加强。"
    elif v(2, 27):
        notes = "2.27：tcache 与 fastbin 交互复杂；仍无 tcache_key、无 safe-linking。"
    elif v(2, 26):
        notes = "2.26：tcache 引入，尚无 tcache_key。"
    else:
        notes = "2.23：无 tcache、无 tcache_key、无 safe-linking；fastbin dup 可用。"
    return GlibcFeatures(
        version=version,
        vt=vt,
        has_tcache=has_tcache,
        tcache_key=v(2, 29),
        safe_linking=v(2, 32),
        malloc_hook=hooks,
        free_hook=hooks,
        realloc_hook=hooks,
        morecore=hooks,
        house_of_force=not v(2, 29),
        house_of_lore=not v(2, 29),
        unsorted_bin_attack=not v(2, 29),
        stdout_vtable_check=v(2, 27),
        tcache_stashing=v(2, 31),
        house_of_apple=v(2, 35),
        tls_dtor_list=v(2, 34),
        small_bin_attack=v(2, 30),
        exit_funcs_pointer_guard=v(2, 34),
        notes=notes,
    )


def version_at_least(version: str, major: int, minor: int) -> bool:
    return version_tuple(version) >= (major, minor)


def version_lt(version: str, major: int, minor: int) -> bool:
    return version_tuple(version) < (major, minor)


def version_range_text(low: tuple[int, int] | None, high: tuple[int, int] | None) -> str:
    """Human readable explicit range, inclusive low, exclusive high."""
    lo = f"{low[0]}.{low[1]}" if low else "任意版本"
    if high:
        return f">= {lo}, < {high[0]}.{high[1]}"
    return f">= {lo}"
