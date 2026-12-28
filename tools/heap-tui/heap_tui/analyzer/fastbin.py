"""Fastbin attack paths: Fastbin Dup and Fastbin Dup into Stack."""

from __future__ import annotations

from ..core.model import Chunk, HeapState, SimulatedAddress
from ..core.version import TCACHE_MAX_CHUNK, TCACHE_MAX_COUNT
from ..hexedit import parse_addr
from ..safe_link import decode_u64, encode_u64, protect, reveal
from ..sim_templates import fake_chunk_prev_size, fake_chunk_size_field
from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    FASTBIN_ISSUES,
    STACK_ISSUES,
    apply_issue_effects,
    dedupe,
    fd_write_instruction,
    na_path,
    sims,
)


def _fastbin_occurrences(state: HeapState) -> tuple[dict[int, list[str]], dict[str, int]]:
    counts: dict[str, int] = {}
    for ids in state.fastbin.values():
        for cid in ids:
            counts[cid] = counts.get(cid, 0) + 1
    return state.fastbin, counts


def _primary_duplicate(state: HeapState) -> tuple[int, list[str], list[str]] | None:
    """Return (idx, chain, duplicate ids) for the first fastbin with a repeat."""
    for idx in sorted(state.fastbin):
        ids = [cid for cid in state.fastbin[idx] if cid in state.chunks]
        duplicates = [cid for cid in ids if ids.count(cid) > 1]
        if duplicates:
            return idx, ids, dedupe(duplicates)
    return None


def _any_fastbin_idx(state: HeapState) -> int | None:
    for idx in sorted(state.fastbin):
        if state.fastbin[idx]:
            return idx
    return None


def _tcache_bypass_detail(ctx: AnalysisContext, idx: int) -> tuple[bool, str]:
    if not ctx.features.has_tcache or not ctx.state.tcache_enabled:
        return True, "无 tcache 或 tcache 已关闭"
    count = len(ctx.state.tcache.get(idx, []))
    return count >= TCACHE_MAX_COUNT, f"tcache[{idx}] count={count}/7"


def _fastbin_dup(ctx: AnalysisContext) -> AttackPath:
    state = ctx.state
    path_id = "fastbin_dup"
    name = "Fastbin Dup"
    glibc_range = ">= 2.23（2.26+ 需绕过 tcache；2.32+ fd 需 safe-linking）"
    reference = "how2heap: fastbin_dup.c / fastbin_dup_consolidate.c；glibc malloc.c: _int_free (fastbin) / _int_malloc (fastbin)"
    risk = (
        "fastbin 使用单链表 fd 且 LIFO；free(A)→free(B)→free(A) 会在 fasttop 检查下形成 A→B→A。"
        "2.26+ tcache 会优先截走 free 的 chunk，需要先填满 tcache 或关闭它；2.32+ 要写入编码后的 fd。"
    )
    any_ids = [cid for ids in state.fastbin.values() for cid in ids]
    dup = _primary_duplicate(state)
    idx = dup[0] if dup else _any_fastbin_idx(state)
    duplicate_ids = dup[2] if dup else []
    has_fastbin = bool(any_ids)
    has_dup = bool(dup)
    bypass_ok, bypass_detail = (_tcache_bypass_detail(ctx, idx) if idx is not None else (True, "无 fastbin 条目"))
    if has_dup:
        # Once the duplicate chain exists, subsequent mallocs can consume it:
        # tcache entries (if any) are drained first, then fastbin is reached.
        bypass_ok = True
        bypass_detail = f"fastbin[{idx}] 重复链已形成；tcache[{idx}] 当前有 {len(state.tcache.get(idx, []))} 个条目，可先被消耗"
    conditions = [
        Condition("glibc 支持 fastbin（2.23+）", True, ctx.version),
        Condition("fastbin 中存在空闲块", has_fastbin, f"{len(any_ids)} 个节点"),
        Condition("形成 A→B→A 的重复链（可返回同一 chunk 两次）", has_dup,
                  f"fastbin[{idx}]: {' → '.join(dup[1]) if dup else '无重复'}"),
        Condition("tcache 不阻断 fastbin 链（已关闭 / 已满 / 重复链已形成）", bypass_ok, bypass_detail),
    ]
    blocking: list[str] = []
    if not has_fastbin:
        blocking.append("fastbin 为空：需先 free fastbin 大小范围（chunk size <= 0x80）的 chunk；2.26+ 需绕过 tcache")
    elif not has_dup:
        blocking.append("需形成 A→B→A 的 fastbin 环：依次 free(A)、free(B)、free(A)（先绕过 fasttop 与 tcache 检查）")
    if has_fastbin and not bypass_ok:
        blocking.append("2.26+ tcache 优先：需先填满对应 tcache（7 个）或关闭 tcache，free 才会落入 fastbin")
    if not has_fastbin:
        feasibility = "blocked"
    elif has_dup:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    first_candidate = (dup[1][0] if dup else (any_ids[0] if any_ids else "{CHUNK}"))
    idx_text = str(idx) if idx is not None else "{IDX}"
    next_steps = [
        f"准备 fastbin 大小（chunk size <= 0x80，如 malloc(0x40) -> chunk 0x50）的至少两个 chunk；当前目标 fastbin[{idx_text}]。",
        "2.26+：先填满对应 tcache（count=7）或关闭 tcache；2.23 无此步骤。",
        "依次 free(A)、free(B)、free(A)：A 不是 fastbin 头部时可通过 fasttop 检查，形成 A→B→A。",
        "连续 malloc 取出 A、B、A，使同一 chunk 被返回两次（之后可叠加写原语）。",
    ]
    if ctx.state.safe_linking:
        if dup and dup[1]:
            cand = ctx.state.chunks.get(dup[1][0])
            if cand is not None:
                next_steps.append(
                    "2.32+：fd 需按 safe-linking 写入；例如将链上 {0}.fd 改为目标时使用 (addr >> 12) ^ target 编码。".format(cand.id)
                )
    path = AttackPath(
        id=path_id, name=name, category="fastbin", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=next_steps,
        target_hint=ctx.target.hint,
        placeholders={"CHUNK": first_candidate, "IDX": idx_text},
        risk_note=risk, reference=reference,
        uses_simulated=[], missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, FASTBIN_ISSUES)
    return path


def _fake_info(sim: SimulatedAddress) -> dict:
    field = fake_chunk_size_field(sim.content)
    prev = fake_chunk_prev_size(sim.content)
    size_bits_ok = field is not None and (field & ~0x7) == sim.size
    previnuse = bool(field & 1) if field is not None else False
    aligned = sim.size >= 0x20 and sim.size % 0x10 == 0
    return {
        "size_field": field,
        "prev_size": prev,
        "size_bits_ok": size_bits_ok,
        "prev_inuse": previnuse,
        "aligned": aligned,
    }


def _pick_fake(ctx: AnalysisContext, fastbin_dups: dict[int, list[str]]) -> SimulatedAddress | None:
    candidates = sims(ctx, "stack_fake_chunk")
    if not candidates:
        return None

    def score(sim: SimulatedAddress) -> tuple[int, int]:
        info = _fake_info(sim)
        idx = sim.size >> 4
        valid_content = info["size_bits_ok"] and info["prev_inuse"]
        return (2 if (idx in fastbin_dups and valid_content) else 1 if valid_content else 0, 0)

    return max(candidates, key=score)


def _fd_points_to(ctx: AnalysisContext, chunk: Chunk, target_addr: int | None) -> bool:
    if target_addr is None:
        return False
    raw = decode_u64(chunk.fd)
    if raw is None:
        return False
    pos = parse_addr(chunk.addr)
    if pos is None:
        return False
    decoded = reveal(pos, raw) if ctx.state.safe_linking else raw
    return decoded == target_addr


def _fastbin_dup_into_stack(ctx: AnalysisContext) -> AttackPath:
    state = ctx.state
    path_id = "fastbin_dup_into_stack"
    name = "Fastbin Dup into Stack"
    glibc_range = ">= 2.23（2.26+ 需绕过 tcache；2.32+ 需 safe-linking 编码）"
    reference = "how2heap: fastbin_dup_into_stack.c；glibc malloc.c: _int_malloc (fastbin victim->fd)"
    risk = (
        "需要在 fastbin 重复链上用 UAF 把某个 fd 改为栈上 fake chunk 地址，并保证 fake chunk 的 size 字段"
        "落在正确偏移且匹配 fastbin 大小。2.29+ 增加对齐/大小检查，2.32+ fd 使用 safe-linking。"
        "栈地址是否真的可写、是否存在该分配次数，取决于目标程序。"
    )
    fastbin_dups: dict[int, list[str]] = {}
    for idx in sorted(state.fastbin):
        ids = [cid for cid in state.fastbin[idx] if cid in state.chunks]
        dups = [cid for cid in ids if ids.count(cid) > 1]
        if dups:
            fastbin_dups[idx] = ids
    any_fastbin = any(ids for ids in state.fastbin.values())
    fake = _pick_fake(ctx, fastbin_dups)
    missing = [] if fake is not None else ["stack_fake_chunk"]
    missing_templates = {} if fake is not None else {"stack_fake_chunk": "stack_fake_fastbin"}

    info = _fake_info(fake) if fake else None
    fake_idx = (fake.size >> 4) if fake else None
    target_chain = fastbin_dups.get(fake_idx) if fake_idx is not None else None
    if target_chain is None and fastbin_dups:
        # For diagnostics, report the first duplicate chain even if it does not match.
        target_chain_idx = next(iter(fastbin_dups))
        target_chain = fastbin_dups[target_chain_idx]
        if fake_idx is None:
            fake_idx = target_chain_idx
    chain = target_chain or []
    real_dup_ids = [cid for cid in chain if chain.count(cid) > 1]
    candidate = next((cid for cid in chain if cid not in set(real_dup_ids)), None)
    if candidate is None and chain:
        candidate = chain[0]
    cand_chunk = state.chunks.get(candidate) if candidate else None
    fake_addr = parse_addr(fake.addr) if fake and fake.addr.strip() else None
    fd_ok = _fd_points_to(ctx, cand_chunk, fake_addr) if cand_chunk is not None else False
    content_ok = bool(fake and info and info["size_bits_ok"] and info["prev_inuse"] and info["aligned"])
    matching_chain = bool(fake and fake_idx in fastbin_dups and target_chain is not None and fastbin_dups[fake_idx] is target_chain)
    idx_dup_exists = bool(fake and fake_idx in fastbin_dups)

    conditions = [
        Condition("glibc 支持 fastbin（2.23+）", True, ctx.version),
        Condition("fastbin 中存在空闲链", any_fastbin, f"{sum(len(v) for v in state.fastbin.values())} 个节点"),
        Condition("已建模 semantic=stack_fake_chunk 的模拟地址", fake is not None,
                  f"{fake.id}" if fake else "缺失"),
        Condition("fake chunk 的 addr 已填写（栈上 fake chunk 头地址）", bool(fake and fake.addr.strip()),
                  f"{fake.id}.addr={fake.addr or '(空)'}" if fake else "无"),
        Condition("fake chunk 的 size 字段在 content[0x8:0x10] 且匹配 fastbin 大小", content_ok,
                  (f"size={fake.size:#x}, size_field={info['size_field']:#x}" if fake and info and info["size_field"] is not None else "size 字段缺失/偏移错误") if fake else "无"),
        Condition("对应 fastbin 索引存在 A→B→A 重复链", idx_dup_exists and matching_chain,
                  f"fake 需要 fastbin[{fake_idx}]" if fake_idx is not None else "无 fake 索引"),
        Condition("已将候选 chunk 的 fd 写为 fake chunk 地址（经 safe-linking 编码）", fd_ok,
                  f"{candidate}.fd -> {fake.id}.addr" if candidate and fake else "尚未写入"),
    ]

    blocking: list[str] = []
    if not any_fastbin:
        blocking.append("fastbin 为空：需先构造 fastbin dup 布局；2.26+ 需先绕过 tcache（填满或关闭）")
    if fake is None:
        blocking.append("缺少 semantic=stack_fake_chunk 的模拟地址：可一键添加模板（size=0x70，content[0x8:0x10]=0x71）")
    else:
        if not (fake.addr or "").strip():
            blocking.append(f"需填写 {fake.id}.addr 为栈上 fake chunk 头地址（addr 目前为空）")
        if info is not None:
            if not content_ok:
                field = info["size_field"]
                actual = f"0x{field:x}" if field is not None else "不可解析"
                blocking.append(
                    f"{fake.id}.content 中 size 字段不在正确偏移/不合法（content[0x8:0x10] 应为 0x{(fake.size & ~0x7) | 1:x}，实际 {actual}；需 16 字节对齐且 size 匹配）"
                )
        if not idx_dup_exists:
            blocking.append(
                f"fastbin[{fake_idx}] 中没有重复链：需先在该大小上形成 A→B→A（2.26+ 先填满 tcache 或关闭 tcache）"
            )
        elif not matching_chain:
            blocking.append(f"重复链不在 fastbin[{fake_idx}]，与 fake chunk size={fake.size:#x} 不匹配")
        if not fd_ok:
            if candidate and fake:
                prefix = f"需将 {candidate}.fd 写为 {fake.id}.addr（经 safe-linking 编码）"
                if ctx.state.safe_linking:
                    pos = parse_addr(cand_chunk.addr) if cand_chunk else None
                    if pos is not None and fake_addr is not None:
                        enc = protect(pos, fake_addr)
                        prefix += f"：0x{enc:x}，小端 {encode_u64(enc).hex()}"
                    else:
                        prefix += "：需填写 fake.addr 后可计算"
                else:
                    prefix += (
                        f"。当前 glibc {ctx.version} 没有 safe-linking，实际应直接写明文地址；"
                        f"2.32+ 才使用 (addr >> 12) ^ fake.addr 编码"
                    )
                blocking.append(prefix)
            else:
                blocking.append("需将 fastbin 链上候选 chunk 的 fd 写为 fake chunk 地址（经 safe-linking 编码）")

    if not any_fastbin:
        feasibility = "blocked"
    elif fake is None:
        feasibility = "partial"
    elif not (fake.addr or "").strip():
        feasibility = "partial"
    elif not content_ok:
        feasibility = "blocked"
    elif not fd_ok:
        feasibility = "partial"
    elif not (idx_dup_exists and matching_chain):
        feasibility = "partial"
    else:
        feasibility = "feasible"

    steps = [
        "构造 fastbin dup 布局：2.26+ 先填满对应 tcache（7 个）或关闭 tcache；依次 free(A)、free(B)、free(A) 形成重复链。",
        "添加/准备栈上 fake chunk：content[0x0:0x8]=prev_size（可作为 0），content[0x8:0x10]=size|PREV_INUSE（例如 0x70 -> 0x71），并填写 addr 为栈上 fake chunk 头地址。",
    ]
    if candidate and fake:
        steps.append(
            f"通过 UAF 写 {candidate}.fd：2.32+ 写 (addr >> 12) ^ {fake.id}.addr；2.32 之前直接写 {fake.id}.addr（占位符，不生成代码）。"
        )
    else:
        steps.append("通过 UAF 修改重复链上候选 chunk 的 fd，使其指向 fake chunk：2.32+ 使用 (addr >> 12) ^ fake.addr 编码。")
    steps.append("连续 malloc 取出重复链上的块，直到 malloc 返回 fake chunk 地址；随后按目标程序继续构造写原语。")
    placeholders = {
        "CAND": candidate or "{CAND}",
        "FAKE": fake.id if fake else "{FAKE}",
        "FAKE_ADDR": fake.addr if fake and fake.addr else "{FAKE_ADDR}",
        "FAKE_SIZE_FIELD": f"0x{(fake.size & ~0x7) | 1:x}" if fake else "{FAKE_SIZE_FIELD}",
    }
    if candidate and fake and fake_addr is not None and cand_chunk is not None:
        pos = parse_addr(cand_chunk.addr)
        if pos is not None:
            enc = protect(pos, fake_addr)
            placeholders["ENCODED_FD"] = f"0x{enc:x}"
            placeholders["ENCODED_FD_LE"] = encode_u64(enc).hex()
    else:
        placeholders["ENCODED_FD"] = "{ENCODED_FD}"
    path = AttackPath(
        id=path_id, name=name, category="fastbin", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=steps,
        target_hint=(f"目标来自 simulated_addresses 的 {fake.id}" if fake else ctx.target.hint),
        placeholders=placeholders, risk_note=risk, reference=reference,
        uses_simulated=[fake.id] if fake else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, FASTBIN_ISSUES + STACK_ISSUES)
    return path


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [_fastbin_dup(ctx), _fastbin_dup_into_stack(ctx)]
