"""Tcache attack paths: poisoning, stashing unlink, key bypass, double free."""

from __future__ import annotations

from ..core.model import Chunk
from ..safe_link import decode_u64, reveal
from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    TargetResolution,
    TCACHE_ISSUES,
    apply_issue_effects,
    fd_write_instruction,
    na_path,
    sims,
)
from ..hexedit import format_addr, parse_addr
from ..safe_link import protect


def _tcache_chunk_ids(ctx: AnalysisContext) -> list[str]:
    seen: list[str] = []
    for ids in ctx.state.tcache.values():
        for cid in ids:
            if cid in ctx.state.chunks and cid not in seen:
                seen.append(cid)
    return seen


def _duplicate_ids(ctx: AnalysisContext) -> list[str]:
    dup: list[str] = []
    for ids in ctx.state.tcache.values():
        for cid in ids:
            if ids.count(cid) > 1 and cid not in dup:
                dup.append(cid)
    return dup


def _fd_target(ctx: AnalysisContext, chunk: Chunk) -> int | None:
    pos = parse_addr(chunk.addr)
    raw_value = decode_u64(chunk.fd)
    if pos is None or raw_value is None:
        return None
    if ctx.state.safe_linking:
        return reveal(pos, raw_value)
    return raw_value


def _find_poisoned(ctx: AnalysisContext, target_addr: int | None) -> tuple[Chunk | None, int | None]:
    for cid in _tcache_chunk_ids(ctx):
        chunk = ctx.state.chunks[cid]
        decoded = _fd_target(ctx, chunk)
        if decoded is None:
            continue
        if target_addr is not None and decoded == target_addr:
            return chunk, decoded
    return None, None


def _resolve_poison_target(ctx: AnalysisContext) -> TargetResolution:
    """Resolve TARGET, falling back to examining tcache fd targets.

    Priority remains simulated target_write > target_info TARGET.  When neither
    is set, an fd that points outside the tcache chain is treated as a target
    candidate: if it matches a simulated address its writable flag is used,
    otherwise the target is reported as unmodeled.
    """
    if not ctx.target.unset:
        return ctx.target
    tcache_ids = set(_tcache_chunk_ids(ctx))
    chain_addrs = {
        parse_addr(ctx.state.chunks[cid].addr) for cid in tcache_ids
    }
    chain_addrs.discard(None)
    external: list[int] = []
    for cid in tcache_ids:
        decoded = _fd_target(ctx, ctx.state.chunks[cid])
        if decoded is None or decoded == 0:
            continue
        if decoded in chain_addrs:
            continue
        if decoded not in external:
            external.append(decoded)
    for value in external:
        for sim in ctx.state.simulated_addresses:
            sim_addr = parse_addr(sim.addr)
            if sim_addr is not None and sim_addr == value:
                return TargetResolution(
                    raw=sim.addr.strip(),
                    addr=sim_addr,
                    source="simulated",
                    sim_id=sim.id,
                    writable=sim.writable,
                    modeled=True,
                    hint=f"目标来自 simulated_addresses 的 {sim.id}",
                )
    if external:
        value = external[0]
        return TargetResolution(
            raw=format_addr(value),
            addr=value,
            source="tcache_fd",
            sim_id=None,
            writable=None,
            modeled=False,
            hint=f"目标来自 tcache fd（{format_addr(value)}），但未在 simulated_addresses 中建模，无法校验可写性",
        )
    return ctx.target


def _tcache_poisoning(ctx: AnalysisContext) -> AttackPath:
    features = ctx.features
    name = "Tcache Poisoning"
    glibc_range = ">= 2.26（2.29+ 需处理 tcache_key；2.32+ 需 safe-linking 编码）"
    reference = "how2heap: tcache_poisoning.c；glibc malloc.c: tcache_get / _int_free (tcache)"
    risk = (
        "目标地址必须可写；2.32+ 必须写入 (fd_field_addr >> 12) ^ target，2.29+ 需先绕过 tcache_key。"
        "可行性是启发式判断，实际还要看目标程序的 UAF/写原语与分配次数。"
    )
    path_id = "tcache_poisoning"
    if not features.has_tcache:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason=f"{ctx.version} 无 tcache（2.26 引入）", reference=reference,
            risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 glibc >= 2.26 后，free 的 chunk 才会进入 tcache。"],
        )
    if not ctx.state.tcache_enabled:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason=f"当前 glibc {ctx.version} 的 tcache 已关闭（不适用）", reference=reference,
            risk_note=risk, target_hint=ctx.target.hint,
        )

    unique = _tcache_chunk_ids(ctx)
    duplicates = _duplicate_ids(ctx)
    candidate = ctx.state.chunks[duplicates[0]] if duplicates else (ctx.state.chunks[unique[0]] if unique else None)
    target = _resolve_poison_target(ctx)
    poisoned_chunk, poisoned_value = _find_poisoned(ctx, target.addr)
    entries_ok = bool(unique)
    uaf_ok = bool(duplicates)
    target_specified = not target.unset
    if target.unset:
        writable_ok = False
        writable_reason = "未指定 TARGET：{TARGET} 占位符尚未替换（可在 target_info 或 target_write 模拟地址中填写）"
    elif target.modeled:
        writable_ok = target.writable is True
        writable_reason = (
            f"目标地址 writable=False，不可写（{target.hint}）"
            if not writable_ok
            else ""
        )
    else:
        writable_ok = False
        writable_reason = (
            f"目标地址未建模，无法校验可写性（{target.hint}；可添加 semantic=target_write 的模拟地址）"
        )
    poisoned_ok = poisoned_chunk is not None

    conditions = [
        Condition("glibc 支持且启用了 tcache", True, f"{ctx.version}, tcache_enabled={ctx.state.tcache_enabled}"),
        Condition("tcache 中存在空闲块（UAF/重复释放候选）", entries_ok, f"共 {len(unique)} 个不同的空闲 chunk"),
        Condition("存在 UAF/双重释放链（同一 chunk 在 tcache 链中出现多次）", uaf_ok,
                  f"重复 chunk: {', '.join(duplicates) if duplicates else '无'}"),
        Condition("已指定目标地址 TARGET", target_specified, target.hint),
        Condition("目标地址已建模且 writable=True", writable_ok, target.hint),
        Condition("已有 tcache 条目的 fd 指向 TARGET（已投毒）", poisoned_ok,
                  f"{poisoned_chunk.id}.fd -> {poisoned_value:#x}" if poisoned_chunk is not None and poisoned_value is not None else "尚未发现指向目标的 fd"),
    ]

    blocking: list[str] = []
    if not entries_ok:
        blocking.append("tcache 为空：需先 free 至少一个 tcache 大小范围内的 chunk")
    if not uaf_ok:
        blocking.append("需先构造 UAF/double-free，使 tcache 链出现可重复分配的 chunk")
    if not target_specified:
        blocking.append("需先指定目标 TARGET（target_info 或 target_write 模拟地址）；{TARGET} 占位符未替换")
    elif not writable_ok:
        blocking.append(writable_reason)
    if not poisoned_ok:
        blocking.append("需通过 UAF 写 fd 为目标地址")
    if not conditions[0].satisfied:
        blocking.append("当前 tcache 未启用")

    if not entries_ok:
        feasibility = "blocked"
    elif target_specified and target.modeled and target.writable is False:
        feasibility = "blocked"
    elif entries_ok and uaf_ok and target_specified and writable_ok and poisoned_ok:
        feasibility = "feasible"
    else:
        feasibility = "partial"

    next_steps: list[str] = []
    if not entries_ok:
        next_steps.append("先 malloc 并 free 至少一个不超过 0x410（chunk size）的块进入 tcache。")
    if not uaf_ok:
        next_steps.append("构造重复链：free(A)→free(B)→free(A)；2.29+ 需先用 UAF 清空 tcache_key 或绕过 key 检查。")
    if target_specified:
        if candidate is not None:
            next_steps.append(fd_write_instruction(candidate, target.raw or "{TARGET}", safe_linking=ctx.state.safe_linking))
        else:
            next_steps.append("先准备一个 tcache 空闲块，再按 (chunk.addr >> 12) ^ TARGET 写 fd（2.32+）或直接写目标地址（<2.32）。")
    else:
        next_steps.append("先在 target_info['TARGET'] 或 target_write 模拟地址中给出 TARGET，再按 (chunk.addr >> 12) ^ TARGET 计算 fd。")
    next_steps.append("连续 malloc 取出重复链上的块，使 tcache 头部最终指向 TARGET，再 malloc 一次返回目标地址（仅语义描述，不生成代码）。")
    if features.tcache_key:
        next_steps.append("2.29+：用 UAF 将目标 chunk 的 tcache_key 清 0 后再 free，或利用写原语绕过 key 检查。")
    if target.modeled and target.writable is True and target.addr is not None:
        next_steps.append(f"目标 {target.raw} 已建模为可写（{target.sim_id}）；仍需目标程序提供 UAF/写原语与足够分配次数。")

    placeholders: dict[str, str] = {
        "CHUNK": candidate.id if candidate else "{CHUNK}",
        "CHUNK.addr": candidate.addr if candidate else "{CHUNK.addr}",
        "TARGET": target.raw or "{TARGET}",
    }
    if candidate is not None and target.addr is not None and parse_addr(candidate.addr) is not None:
        encoded = protect(parse_addr(candidate.addr), target.addr)
        placeholders["ENCODED_FD"] = f"0x{encoded:x}"
    else:
        placeholders["ENCODED_FD"] = "{ENCODED_FD}"

    path = AttackPath(
        id=path_id,
        name=name,
        category="tcache",
        glibc_range=glibc_range,
        feasibility=feasibility,
        required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=next_steps,
        target_hint=target.hint,
        placeholders=placeholders,
        risk_note=risk,
        reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[],
        missing_templates={},
    )
    apply_issue_effects(ctx, path, TCACHE_ISSUES)
    return path


def _tcache_stashing_unlink(ctx: AnalysisContext) -> AttackPath:
    features = ctx.features
    path_id = "tcache_stashing_unlink"
    name = "Tcache Stashing Unlink"
    glibc_range = ">= 2.31"
    reference = "how2heap: tcache_stashing_unlink_attack.c；glibc malloc.c: _int_malloc (smallbin + tcache stashing)"
    risk = "2.31+ 的 calloc/smallbin 路径在填充 tcache 时会解链 smallbin；需要可控的 bk 与目标可写，细节随版本变化。"
    if not features.tcache_stashing:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason=f"需 glibc >= 2.31（当前 {ctx.version} 不支持该 stashing 路径）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.31+ 后构造 smallbin 与未满 tcache 的布局。"],
        )
    if not ctx.state.tcache_enabled:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason="tcache 已关闭，Tcache Stashing Unlink 不适用", reference=reference,
            risk_note=risk, target_hint=ctx.target.hint,
        )
    small_ids = [cid for ids in ctx.state.small.values() for cid in ids if cid in ctx.state.chunks]
    tcache_room = any(len(ctx.state.tcache.get(idx, [])) < 7 for idx in range(0, 0x42)) or not ctx.state.tcache
    target = ctx.target
    target_ok = target.modeled and target.writable is True and not target.unset
    conditions = [
        Condition("glibc >= 2.31 且 tcache 启用", True),
        Condition("smallbin 中至少有 1 个块", bool(small_ids), f"{len(small_ids)} 个"),
        Condition("smallbin 中有至少 2 个块可供 stashing 链操作", len(small_ids) >= 2, f"{len(small_ids)} 个"),
        Condition("tcache 对应大小仍有空位（<7）", tcache_room),
        Condition("目标地址来自可写的 target_write 模拟项", target_ok, target.hint),
    ]
    blocking: list[str] = []
    if not small_ids:
        blocking.append("smallbin 为空：需先构造至少两个 smallbin 块（free 后经 unsorted 排序，并填满对应 tcache 阻止直接回填）")
    elif len(small_ids) < 2:
        blocking.append("smallbin 只有 1 个块：Tcache Stashing Unlink 需要至少 2 个块才能解链后写入 tcache")
    if not tcache_room:
        blocking.append("tcache 已满，无法触发 stashing")
    if not target_ok:
        blocking.append("需指定且建模一个可写目标（semantic=target_write, writable=True）；target_info 回退无法校验可写性")
    if not small_ids:
        feasibility = "blocked"
    elif len(small_ids) >= 2 and tcache_room and target_ok:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    steps = [
        "构造 smallbin 布局：准备至少两个 smallbin 大小的块，先填满对应 tcache，再经 unsorted 排序进入 smallbin。",
        "通过 UAF/off-by-null 改写 smallbin 链尾部块的 bk 为 TARGET - 0x10（占位符，具体偏移以目标 glibc 为准）。",
        "调用 calloc/触发 smallbin 分配的 malloc 路径，让 stashing 把伪造链表节点搬入 tcache；随后按 tcache poisoning 取出目标。",
    ]
    path = AttackPath(
        id=path_id, name=name, category="tcache", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions, blocking_reasons=blocking,
        next_steps=steps, target_hint=target.hint,
        placeholders={"TARGET": target.raw or "{TARGET}", "SMALLBIN_COUNT": str(len(small_ids))},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, ["orphan_free_chunk", "bin_inuse_mismatch", "chunk_bin_mismatch", "safe_link_unencoded", "tcache_count_mismatch", "chunk_in_multiple_bins"])
    return path


def _tcache_key_bypass(ctx: AnalysisContext) -> AttackPath:
    features = ctx.features
    path_id = "tcache_key_bypass"
    name = "Tcache Key Bypass"
    glibc_range = ">= 2.29"
    reference = "how2heap: tcache_key_bypass / tcache_house_of_spirit 相关章节；glibc malloc.c: tcache_entry.key / e->key == tcache"
    risk = "2.29+ 的 tcache 双重释放检查依赖 e->key；清空 key 或篡改 key 即可绕过。2.32+ 的 safe-linking 是独立机制。"
    if not features.tcache_key:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason=f"{ctx.version} 无 tcache_key（2.29 引入），该路径不适用",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["2.26–2.28 直接走 Tcache Double Free；2.23 无 tcache。"],
        )
    if not features.has_tcache or not ctx.state.tcache_enabled:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason="tcache 未启用，tcache_key 绕过不适用", reference=reference,
            risk_note=risk, target_hint=ctx.target.hint,
        )
    unique = _tcache_chunk_ids(ctx)
    duplicates = _duplicate_ids(ctx)
    cleared = [cid for cid in unique if ctx.state.chunks[cid].tcache_key is None]
    evidence = bool(duplicates or cleared)
    conditions = [
        Condition("glibc 2.29+ 且 tcache 启用", True),
        Condition("tcache 中存在空闲块", bool(unique), f"{len(unique)} 个"),
        Condition("已有被清空/绕过的 tcache_key（或重复链证据）", evidence,
                  f"duplicate={duplicates or '无'}, cleared={cleared or '无'}"),
    ]
    blocking: list[str] = []
    if not unique:
        blocking.append("tcache 为空：需先 free 一个 chunk 进入 tcache")
    if unique and not evidence:
        blocking.append("需通过 UAF/写原语把目标 chunk 的 tcache_key 清 0，然后再 free 同一 chunk 以绕过 double free 检查")
    if not unique:
        feasibility = "blocked"
    elif evidence:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    steps = [
        "free 一个 chunk 进入 tcache（2.29+ 会写入 tcache_key）。",
        "通过 UAF 或编辑原语把该 chunk 的 tcache_key 清为 0 / 改为不同的 key（仅语义，不提供代码）。",
        "再次 free 同一 chunk：key 检查不再命中，该 chunk 第二次进入 tcache 链。",
    ]
    path = AttackPath(
        id=path_id, name=name, category="tcache", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=steps,
        target_hint=ctx.target.hint,
        placeholders={"CHUNK": (duplicates or cleared or unique or ["{CHUNK}"])[0]},
        risk_note=risk, reference=reference,
        uses_simulated=[], missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, ["orphan_free_chunk", "tcache_count_mismatch", "tcache_in_version", "bin_inuse_mismatch", "chunk_bin_mismatch", "safe_link_unencoded"])
    return path


def _tcache_double_free(ctx: AnalysisContext) -> AttackPath:
    features = ctx.features
    path_id = "tcache_double_free"
    name = "Tcache Double Free"
    glibc_range = "2.26 <= version < 2.29"
    reference = "how2heap: tcache_dup.c（2.26–2.28）；glibc malloc.c: _int_free (tcache without key check)"
    risk = "2.26–2.28 的 tcache 没有 key 字段，同一 chunk 可被连续 free；2.29+ 被 tcache_key 检查阻止（见 Tcache Key Bypass）。"
    if not features.has_tcache:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason=f"{ctx.version} 无 tcache", reference=reference,
            risk_note=risk, target_hint=ctx.target.hint,
        )
    if features.tcache_key:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason=f"{ctx.version} 已引入 tcache_key（2.29+），阻止直接 tcache double free；请改用 Tcache Key Bypass",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["先绕过 tcache_key，或切换到 2.26–2.28。"],
        )
    if not ctx.state.tcache_enabled:
        return na_path(
            path_id=path_id, name=name, category="tcache", glibc_range=glibc_range,
            reason="tcache 已关闭，不适用", reference=reference, risk_note=risk,
            target_hint=ctx.target.hint,
        )
    unique = _tcache_chunk_ids(ctx)
    duplicates = _duplicate_ids(ctx)
    conditions = [
        Condition("glibc 2.26–2.28 且 tcache 启用", True),
        Condition("tcache 中存在空闲块", bool(unique), f"{len(unique)} 个"),
        Condition("同一 chunk 已在 tcache 链中出现多次", bool(duplicates), f"duplicate={duplicates or '无'}"),
    ]
    blocking: list[str] = []
    if not unique:
        blocking.append("tcache 为空：先 free 一个 chunk 进入 tcache")
    elif not duplicates:
        blocking.append("需再次 free 同一 chunk（2.26–2.28 无 tcache_key 检查）以形成重复链")
    if not unique:
        feasibility = "blocked"
    elif duplicates:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    steps = [
        "free 一个 tcache 大小范围内的 chunk（例如 A）。",
        "再次 free 同一个 chunk A（2.26–2.28 无 key 检查，链中出现重复 A）。",
        "连续 malloc 两次可两次取得 A（仅描述操作语义，不生成代码）。",
    ]
    path = AttackPath(
        id=path_id, name=name, category="tcache", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=steps, target_hint=ctx.target.hint,
        placeholders={"CHUNK": (duplicates or unique or ["{CHUNK}"])[0]},
        risk_note=risk, reference=reference,
        uses_simulated=[], missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, ["orphan_free_chunk", "tcache_count_mismatch", "tcache_in_version", "bin_inuse_mismatch", "chunk_bin_mismatch"])
    return path


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [
        _tcache_poisoning(ctx),
        _tcache_stashing_unlink(ctx),
        _tcache_key_bypass(ctx),
        _tcache_double_free(ctx),
    ]
