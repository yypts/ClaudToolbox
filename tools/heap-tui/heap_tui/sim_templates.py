"""Templates for simulated addresses.

A simulated memory region is just user-entered bytes.  For ``stack_fake_chunk``
the region starts at the fake chunk header, so the layout is::

    content[0x00:0x08]  prev_size
    content[0x08:0x10]  size  (size | PREV_INUSE)
    content[0x10:...]   fd / user data

That is the x86_64 chunk layout where the size field sits eight bytes before
the user data pointer.  The helper only writes bytes; it proves nothing about
a real allocator's later checks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .core.model import HeapState, SimulatedAddress
from .core.version import get_features
from .safe_link import encode_u64


def make_fake_chunk_content(size: int, *, prev_size: int = 0, prev_inuse: bool = True) -> bytes:
    """Return content with prev_size and size at the conventional offsets."""
    content = bytearray(max(size, 0x10))
    content[0:8] = int(prev_size & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    size_field = (size & ~0x7) | (1 if prev_inuse else 0)
    content[8:16] = size_field.to_bytes(8, "little")
    return bytes(content)


def fake_chunk_size_field(content: bytes) -> int | None:
    if len(content) < 16:
        return None
    return int.from_bytes(content[8:16], "little")


def fake_chunk_prev_size(content: bytes) -> int | None:
    if len(content) < 8:
        return None
    return int.from_bytes(content[0:8], "little")


@dataclass(frozen=True)
class SimTemplate:
    key: str
    label: str
    id_base: str
    region: str
    size: int
    semantic: str
    writable: bool = True
    leakable: bool = False
    content: bytes = b""
    notes: str = ""


def _fake_fastbin_notes() -> str:
    return (
        "Fastbin Dup into Stack 用。content 自 fake chunk 头开始，size 字段位于 offset 0x8"
        "（user_data 起始前 8 字节）；size=0x70 写入 0x71。addr 由用户填写为栈上 fake chunk 头地址。"
    )


def _fake_spirit_notes() -> str:
    return (
        "House of Spirit 用。content[0x0:0x8]=prev_size 0，content[0x8:0x10]=size|PREV_INUSE=0x61。"
        "仍需目标程序满足 next chunk 的 size 校验；addr 由用户填写。"
    )


def _stack_leak_notes(version: str) -> str:
    if get_features(version).has_tcache and get_features(version).safe_linking:
        extra = "2.34+ 的 __libc_argv 仍存在，2.32+ safe-linking 不影响该泄露路径。"
    elif get_features(version).has_tcache:
        extra = "2.23–2.31 与 2.34+ 均存在 __libc_argv 残留指针；2.32+ safe-linking 不影响该路径。"
    else:
        extra = "2.23 无 tcache/safe-linking；__libc_argv 残留指针路径可用，2.34+ 同样保留。"
    return "栈上残留 argv 指针占位（如 __libc_argv[0]）。" + extra + " addr 由用户填写；本工具不读取任何内存。"


TEMPLATES: dict[str, SimTemplate] = {
    "stack_fake_fastbin": SimTemplate(
        key="stack_fake_fastbin",
        label="栈上 fake chunk（fastbin dup into stack，size=0x70）",
        id_base="STACK_FAKE_0",
        region="stack",
        size=0x70,
        semantic="stack_fake_chunk",
        content=make_fake_chunk_content(0x70),
        notes=_fake_fastbin_notes(),
    ),
    "stack_fake_spirit": SimTemplate(
        key="stack_fake_spirit",
        label="栈上 fake chunk（House of Spirit，size=0x60）",
        id_base="STACK_FAKE_0",
        region="stack",
        size=0x60,
        semantic="stack_fake_chunk",
        content=make_fake_chunk_content(0x60),
        notes=_fake_spirit_notes(),
    ),
    "got_free": SimTemplate(
        key="got_free",
        label="GOT 表项（free@GOT）",
        id_base="GOT_FREE",
        region="got",
        size=8,
        semantic="got_entry",
        writable=True,
        notes="GOT 表项占位。writable=True 代表 Partial RELRO/可写页面；改成 False 会被 GOT 覆盖路径判为 blocked（Full RELRO）。",
    ),
    "free_hook": SimTemplate(
        key="free_hook",
        label="__free_hook 槽位",
        id_base="__free_hook",
        region="hook",
        size=8,
        semantic="hook_slot",
        writable=True,
        notes="2.34+ 已移除 __malloc_hook/__free_hook/__realloc_hook；切到 2.34+ 时仅标相关路径 not_applicable，不删除本项。",
    ),
    "stdout": SimTemplate(
        key="stdout",
        label="_IO_2_1_stdout_（libc 数据目标）",
        id_base="_IO_2_1_stdout_",
        region="libc",
        size=0x100,
        semantic="libc_data",
        writable=True,
        notes="FSOP / House of Orange / House of Apple 系列的 stdout 目标占位。偏移以目标 libc 为准，本工具不内置偏移。",
    ),
    "exit_funcs": SimTemplate(
        key="exit_funcs",
        label="exit_funcs（libc 数据目标）",
        id_base="exit_funcs",
        region="libc",
        size=0x100,
        semantic="libc_data",
        writable=True,
        notes="2.34+ exit_funcs 结构变化并需 pointer_guard；本工具仅标注前提，不生成伪造结构。",
    ),
    "global_max_fast": SimTemplate(
        key="global_max_fast",
        label="global_max_fast（libc 数据目标）",
        id_base="global_max_fast",
        region="libc",
        size=8,
        semantic="libc_data",
        writable=True,
        notes="Large Bin Attack 常见目标占位；成功后会扩大 fastbin 接受范围，具体偏移以目标 libc 为准。",
    ),
    "stack_argv": SimTemplate(
        key="stack_argv",
        label="栈上残留 argv 指针（stack_leak）",
        id_base="STACK_LEAK_0",
        region="stack",
        size=8,
        semantic="stack_leak",
        writable=False,
        leakable=True,
        notes=_stack_leak_notes("2.31"),
    ),
    "morecore": SimTemplate(
        key="morecore",
        label="__morecore（libc 数据目标）",
        id_base="__morecore",
        region="libc",
        size=8,
        semantic="libc_data",
        writable=True,
        notes="2.34 移除 __morecore；2.34+ 仅作版本对照，相关路径标 not_applicable。",
    ),
    "target_write": SimTemplate(
        key="target_write",
        label="任意目标写地址（target_write）",
        id_base="TARGET",
        region="other",
        size=8,
        semantic="target_write",
        writable=True,
        notes="作为攻击路径的 TARGET 目标；优先于 target_info 中的 TARGET。addr 由用户填写。",
    ),
}

# Sensible defaults when only a semantic is known.
DEFAULT_TEMPLATE_FOR_SEMANTIC: dict[str, str] = {
    "stack_fake_chunk": "stack_fake_fastbin",
    "got_entry": "got_free",
    "hook_slot": "free_hook",
    "libc_data": "stdout",
    "stack_leak": "stack_argv",
    "target_write": "target_write",
}

TEMPLATE_ORDER: list[str] = [
    "stack_fake_fastbin", "stack_fake_spirit", "got_free", "free_hook",
    "stdout", "exit_funcs", "global_max_fast", "morecore", "stack_argv", "target_write",
]


def template_label(key: str) -> str:
    return TEMPLATES[key].label


def unique_sim_id(state: HeapState, base: str) -> str:
    existing = {sim.id for sim in state.simulated_addresses}
    if base not in existing:
        return base
    match = re.match(r"^(.*?)(\d+)$", base)
    if match:
        prefix, number_text = match.group(1), match.group(2)
        number = int(number_text)
        while f"{prefix}{number}" in existing:
            number += 1
        return f"{prefix}{number}"
    n = 1
    while f"{base}_{n}" in existing:
        n += 1
    return f"{base}_{n}"


def create_from_template(state: HeapState, key: str, *, addr: str = "") -> SimulatedAddress:
    if key not in TEMPLATES:
        raise KeyError(f"未知模拟地址模板: {key}")
    tpl = TEMPLATES[key]
    sim = SimulatedAddress(
        id=unique_sim_id(state, tpl.id_base),
        addr=addr,
        region=tpl.region,
        size=tpl.size,
        content=bytes(tpl.content),
        semantic=tpl.semantic,
        writable=tpl.writable,
        leakable=tpl.leakable,
        notes=tpl.notes,
    )
    if key == "stack_argv":
        sim.notes = _stack_leak_notes(state.glibc_version)
    state.simulated_addresses.append(sim)
    return sim


def add_missing_simulated(state: HeapState, semantics: list[str], templates: dict[str, str] | None = None) -> list[SimulatedAddress]:
    """Add one template per missing semantic.  ``addr`` stays empty."""
    templates = templates or {}
    created: list[SimulatedAddress] = []
    for semantic in semantics:
        key = templates.get(semantic) or DEFAULT_TEMPLATE_FOR_SEMANTIC.get(semantic)
        if not key or key not in TEMPLATES:
            continue
        created.append(create_from_template(state, key))
    return created


def upsert_simulated(state: HeapState, sim: SimulatedAddress) -> None:
    for i, existing in enumerate(state.simulated_addresses):
        if existing.id == sim.id:
            state.simulated_addresses[i] = sim
            return
    state.simulated_addresses.append(sim)
