"""House-of-X attack paths (Force, Spirit, Einherjar, Lore, Orange, Apple family)."""

from __future__ import annotations

from ..core.model import Chunk, SimulatedAddress
from ..core.version import TCACHE_MAX_COUNT, get_features
from ..hexedit import parse_addr
from ..sim_templates import fake_chunk_prev_size, fake_chunk_size_field
from .base import (
    AttackPath,
    Condition,
    AnalysisContext,
    STACK_ISSUES,
    TOP_ISSUES,
    apply_issue_effects,
    na_path,
    sims,
)


def _valid_spirit(sim: SimulatedAddress) -> bool:
    field = fake_chunk_size_field(sim.content)
    prev = fake_chunk_prev_size(sim.content)
    return (
        bool((sim.addr or "").strip())
        and sim.size >= 0x20
        and sim.size % 0x10 == 0
        and field is not None
        and (field & ~0x7) == sim.size
        and (field & 1) == 1
        and prev == 0
    )


def _pick_fake(ctx: AnalysisContext) -> SimulatedAddress | None:
    candidates = sims(ctx, "stack_fake_chunk")
    if not candidates:
        return None
    for sim in candidates:
        if _valid_spirit(sim):
            return sim
    return candidates[0]


def _pick_stdout(ctx: AnalysisContext) -> SimulatedAddress | None:
    candidates = [sim for sim in sims(ctx, "libc_data") if "stdout" in sim.id.lower()]
    if not candidates:
        return None
    for sim in candidates:
        if sim.writable:
            return sim
    return candidates[0]


def _house_of_force(ctx: AnalysisContext) -> AttackPath:
    path_id = "house_of_force"
    name = "House of Force"
    glibc_range = "2.23 <= version < 2.29"
    reference = "how2heap: house_of_force.c；glibc malloc.c: _int_malloc (top chunk size 校验)"
    risk = (
        "House of Force 需要能覆盖 top.size，并把 top 指针移动到目标附近；2.29 起加入 top size 校验后失效。"
        "本工具不给出具体请求大小或目标差值，需按目标 glibc 与地址自行计算。"
    )
    if not ctx.features.house_of_force:
        return na_path(
            path_id=path_id, name=name, category="house", glibc_range=glibc_range,
            reason=f"2.29 移除 top.size 可覆盖条件（当前 glibc {ctx.version} 的 House of Force 不适用）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.23–2.28 再评估 House of Force。"],
            conditions=[Condition("glibc < 2.29（top.size 可覆盖条件仍存在）", False, ctx.version)],
        )
    top = ctx.state.chunks.get(ctx.state.top or "")
    top_writable = bool(ctx.state.target_info.get("top_writable", True))
    target = ctx.target
    target_not_forbidden = not (target.modeled and target.writable is False)
    conditions = [
        Condition("glibc 在 2.29 之前（top.size 可覆盖条件存在）", True, ctx.version),
        Condition("top chunk 存在", top is not None, ctx.state.top or "(无)"),
        Condition("top.size 可控（可被覆盖为任意值）", top_writable,
                  f"target_info['top_writable']={top_writable}"),
        Condition("目标地址未被显式标记为不可写（可按 {TARGET} 占位符推演）", target_not_forbidden, target.hint),
    ]
    blocking: list[str] = []
    if top is None:
        blocking.append("top chunk 不存在：House of Force 需要可用的 top 指针")
    if not top_writable:
        blocking.append("top.size 不可控：需能在目标程序中覆盖 top.size（操作面板勾选 top.size 可控后推演）")
    if not target_not_forbidden:
        blocking.append(f"目标地址 writable=False，不可写（{target.hint}）")
    if top is None or not top_writable or not target_not_forbidden:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    target_text = target.raw or "{TARGET}"
    top_addr = top.addr if top else "{TOP_ADDR}"
    next_steps = [
        "将 top.size 覆盖为极大的值（例如全 1 的补码语义），使下一次从 top 切分的 malloc 能把 top 指针推向目标。",
    ]
    if target.unset:
        next_steps.append("先在 target_info['TARGET'] 或 target_write 中填入 TARGET；当前以 {TARGET} 占位符推演，具体差值无法计算。")
    else:
        next_steps.append(
            f"按 (TARGET - top.addr - 2*SIZE_SZ) 的对齐语义计算一次 malloc 请求大小（TARGET={target_text}, top.addr={top_addr}；"
            "本工具不自动计算或生成利用脚本）。"
        )
    next_steps.append("再次 malloc 使返回地址落到目标附近，然后通过后续分配/写原语覆盖目标（仅描述操作语义）。")
    path = AttackPath(
        id=path_id, name=name, category="house", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=next_steps,
        target_hint=target.hint,
        placeholders={"TOP": "TOP", "TOP_ADDR": top_addr, "TOP_SIZE": f"0x{top.size:x}" if top else "{TOP_SIZE}", "TARGET": target_text},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    # A huge/odd top.size is exactly what House of Force writes, so do not let
    # the generic top_size_abnormal warning lower this path.
    apply_issue_effects(ctx, path, ["top_missing", "top_in_bin", "orphan_free_chunk"])
    return path


def _house_of_spirit(ctx: AnalysisContext) -> AttackPath:
    features = ctx.features
    path_id = "house_of_spirit"
    name = "House of Spirit"
    glibc_range = ">= 2.23（2.23 fastbin <= 0x80；2.26+ 可走 tcache <= 0x410）"
    reference = "how2heap: house_of_spirit.c；glibc malloc.c: _int_free (next chunk size / fastbin checks)"
    risk = (
        "需在可写区域伪造一个带合法 size 的 chunk，并让程序 free 该地址；next chunk 的 size 校验、对齐、"
        "tcache/fastbin 归属都取决于版本与目标程序。验证只检查本模型能看到的 content 字节，不保证真实 glibc 一定接受。"
    )
    fake = _pick_fake(ctx)
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    if fake is None:
        missing = ["stack_fake_chunk"]
        missing_templates = {"stack_fake_chunk": "stack_fake_spirit"}
    field = fake_chunk_size_field(fake.content) if fake else None
    prev = fake_chunk_prev_size(fake.content) if fake else None
    size_aligned = bool(fake and fake.size >= 0x20 and fake.size % 0x10 == 0)
    size_in_version = bool(
        fake and (
            fake.size <= 0x80
            or (features.has_tcache and features.has_tcache and fake.size <= 0x410)
        )
    )
    content_size_ok = bool(fake and field is not None and (field & ~0x7) == fake.size)
    prev_inuse_ok = bool(field is not None and (field & 1) == 1)
    prev_size_zero = prev == 0
    addr_filled = bool(fake and (fake.addr or "").strip())
    expected_field = ((fake.size & ~0x7) | 1) if fake else 0
    actual_field = f"0x{field:x}" if field is not None else "不可解析/缺失"
    conditions = [
        Condition("glibc 支持 fastbin/tcache 释放路径", True, ctx.version),
        Condition("已建模 semantic=stack_fake_chunk 的模拟地址", fake is not None,
                  fake.id if fake else "缺失"),
        Condition("fake chunk 的 addr 已填写", addr_filled,
                  f"{fake.id}.addr={fake.addr or '(空)'}" if fake else "无"),
        Condition("size 16 字节对齐且 >= 0x20", size_aligned,
                  f"size={fake.size:#x}" if fake else "无"),
        Condition("size 在当前版本的 House of Spirit 可接受范围（2.23 <=0x80；2.26+ <=0x410）", size_in_version,
                  f"size={fake.size:#x}" if fake else "无"),
        Condition("content[0x8:0x10] 的 size 字段合法（size|PREV_INUSE）", content_size_ok and prev_inuse_ok,
                  f"期望 0x{expected_field:x}，实际 {actual_field}"),
        Condition("prev_size（content[0x0:0x8]）为 0", prev_size_zero if fake else False,
                  f"prev_size={prev if prev is not None else '不可解析'}" if fake else "无"),
        Condition("size 字段的 PREV_INUSE 位为 1", prev_inuse_ok,
                  f"size_field&1={int(prev_inuse_ok)}"),
    ]
    blocking: list[str] = []
    if fake is None:
        blocking.append("缺少 semantic=stack_fake_chunk 的模拟地址：可用一键添加模板（size=0x60，content[0x8:0x10]=0x61）")
    else:
        if not addr_filled:
            blocking.append(f"需填写 {fake.id}.addr 为栈上 fake chunk 头地址")
        if not size_aligned:
            blocking.append(f"{fake.id}.size={fake.size:#x} 未对齐或过小（需 16 字节对齐且 >= 0x20）")
        if not size_in_version:
            blocking.append(f"{fake.id}.size={fake.size:#x} 超出当前版本 House of Spirit 可放入的范围（2.23 fastbin <=0x80；2.26+ tcache <=0x410）")
        if not content_size_ok:
            blocking.append(
                f"size 字段不在正确偏移：{fake.id}.content[0x8:0x10] 应为 0x{expected_field:x}（size|PREV_INUSE），实际 {actual_field}"
            )
        elif field is not None and not prev_inuse_ok:
            blocking.append(
                f"size 字段不在正确偏移/不合法：{fake.id}.content[0x8:0x10] 应为 0x{expected_field:x}（PREV_INUSE 位必须为 1），实际 {actual_field}"
            )
        if not prev_size_zero:
            blocking.append(f"{fake.id}.content[0x0:0x8] 的 prev_size 应为 0，实际 {prev if prev is not None else '不可解析'}")

    hard_bad = bool(fake and (not size_aligned or not size_in_version or not content_size_ok or not prev_size_zero or (field is not None and not prev_inuse_ok)))
    if fake is None:
        feasibility = "partial"
    elif not addr_filled:
        feasibility = "partial"
    elif hard_bad:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    next_steps = [
        "准备 fake chunk：content[0x0:0x8]=prev_size（0）、content[0x8:0x10]=size|PREV_INUSE（例如 0x60 -> 0x61），并填写 addr 为栈上区域地址。",
        "核对 addr+size 处 next chunk 的 size 字段能通过目标 glibc 的检查（例如落在下一个合法 chunk 的大小范围内）；本工具未建模该地址处的真实内容。",
        "让目标程序对 fake chunk 地址执行 free（需要任意 free / 指针改写等漏洞原语），随后 malloc 取回该栈地址。",
    ]
    path = AttackPath(
        id=path_id, name=name, category="house", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=next_steps,
        target_hint=(f"目标来自 simulated_addresses 的 {fake.id}" if fake else ctx.target.hint),
        placeholders={
            "FAKE": fake.id if fake else "{FAKE}",
            "FAKE_ADDR": fake.addr if fake and fake.addr else "{FAKE_ADDR}",
            "FAKE_SIZE": f"0x{fake.size:x}" if fake else "{FAKE_SIZE}",
            "FAKE_SIZE_FIELD": f"0x{expected_field:x}" if fake else "{FAKE_SIZE_FIELD}",
        },
        risk_note=risk, reference=reference,
        uses_simulated=[fake.id] if fake else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, STACK_ISSUES)
    return path


def _house_of_einherjar(ctx: AnalysisContext) -> AttackPath:
    path_id = "house_of_einherjar"
    name = "House of Einherjar"
    glibc_range = ">= 2.23（2.29+ 检查加强，需更多前提）"
    reference = "how2heap: house_of_einherjar.c；glibc malloc.c: _int_free (backward consolidation / unlink)"
    risk = (
        "House of Einherjar 通过 off-by-null 清除 prev_inuse，并用伪造的 prev_size 让 free 时向后合并到可控 fake chunk。"
        "2.29+ 的 prev_size / unlink 检查更严格；本工具只检查 fake chunk 的 size 布局与一个显式的 off-by-null 前提标记。"
    )
    fake = _pick_fake(ctx)
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    if fake is None:
        missing = ["stack_fake_chunk"]
        missing_templates = {"stack_fake_chunk": "stack_fake_spirit"}
    info_ok = bool(fake and _valid_spirit(fake))
    offby = bool(ctx.state.target_info.get("off_by_null", False))
    conditions = [
        Condition("已建模 semantic=stack_fake_chunk 的模拟地址", fake is not None, fake.id if fake else "缺失"),
        Condition("fake chunk 的 addr 已填写且 size 字段合法", bool(fake and (fake.addr or "").strip() and info_ok),
                  f"{fake.id}: content[0x8:0x10] 应为 0x{((fake.size & ~0x7) | 1):x}" if fake else "无"),
        Condition("目标程序可提供 off-by-null（清 prev_inuse 的写原语）", offby,
                  "target_info['off_by_null'] 未置 True；本工具不自动推断目标程序漏洞"),
    ]
    blocking: list[str] = []
    if fake is None:
        blocking.append("缺少 semantic=stack_fake_chunk 的模拟地址：可一键添加模板")
    else:
        if not (fake.addr or "").strip():
            blocking.append(f"需填写 {fake.id}.addr 为 fake chunk 头地址")
        if not info_ok:
            blocking.append(f"{fake.id}.content 的 size/prev_size 不满足基本布局（content[0x8:0x10] 应为 0x{((fake.size & ~0x7) | 1):x}，prev_size 应为 0）")
    if not offby:
        blocking.append("需目标程序提供 off-by-null 写原语（清 prev_inuse）；本工具以 target_info['off_by_null']=True 作为已确认标记")
    if fake is None:
        feasibility = "partial"
    elif not info_ok or not (fake.addr or "").strip():
        feasibility = "blocked"
    elif not offby:
        feasibility = "partial"
    else:
        feasibility = "feasible"
    next_steps = [
        "在可控区域准备 fake chunk，并让它的 size 字段位于正确偏移（content[0x8:0x10]）。",
        "用 off-by-null 改写相邻 chunk 的 prev_inuse 位与 prev_size，使 free 时向后合并到 fake chunk（占位符，不生成代码）。",
        "构造 fake chunk 的 fd/bk 以满足 unlink 的完整性校验；2.29+ 需额外处理检查加强。",
        "触发 free 合并后，让重叠 chunk 被重新分配以取得写原语。",
    ]
    path = AttackPath(
        id=path_id, name=name, category="house", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=next_steps,
        target_hint=(f"目标来自 simulated_addresses 的 {fake.id}" if fake else ctx.target.hint),
        placeholders={"FAKE": fake.id if fake else "{FAKE}", "FAKE_ADDR": fake.addr if fake and fake.addr else "{FAKE_ADDR}"},
        risk_note=risk, reference=reference,
        uses_simulated=[fake.id] if fake else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, STACK_ISSUES + ["prev_size_mismatch"])
    return path


def _house_of_lore(ctx: AnalysisContext) -> AttackPath:
    path_id = "house_of_lore"
    name = "House of Lore"
    glibc_range = "2.23 <= version < 2.29"
    reference = "how2heap: house_of_lore.c；glibc malloc.c: _int_malloc (smallbin 链) / unlink"
    risk = "House of Lore 伪造 smallbin 链让 malloc 返回栈上 fake chunk；需要 smallbin 布局与可控 bk。2.29+ 的检查加强后该路径失效。"
    if not ctx.features.house_of_lore:
        return na_path(
            path_id=path_id, name=name, category="house", glibc_range=glibc_range,
            reason=f"2.29+ 的 smallbin/unlink 检查加强，House of Lore 不适用（当前 glibc {ctx.version}）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.23–2.28 再评估 House of Lore。"],
        )
    small = [cid for ids in ctx.state.small.values() for cid in ids if cid in ctx.state.chunks]
    target = ctx.target
    bypass_ok = (not ctx.features.has_tcache or not ctx.state.tcache_enabled or
                 all(len(ctx.state.tcache.get(ctx.state.chunks[cid].size >> 4, [])) >= TCACHE_MAX_COUNT for cid in small))
    conditions = [
        Condition("glibc 在 2.29 之前", True, ctx.version),
        Condition("smallbin 中至少有 2 个块", len(small) >= 2, f"{len(small)} 个"),
        Condition("tcache 不拦截（已关闭或对应 tcache 已满）", bypass_ok),
        Condition("目标地址已建模且 writable=True", target.modeled and target.writable is True, target.hint),
    ]
    blocking: list[str] = []
    if len(small) < 2:
        blocking.append("smallbin 至少需要两个块：一个用于取回，一个用于伪造链尾 bk 指向栈上 fake chunk")
    if not bypass_ok:
        blocking.append("tcache 尚有空位：需先填满对应 tcache 或关闭 tcache")
    if target.unset:
        blocking.append("需先指定 TARGET（target_info 或 target_write 模拟地址）")
    elif target.modeled and target.writable is False:
        blocking.append(f"目标地址 writable=False，不可写（{target.hint}）")
    elif not target.modeled:
        blocking.append(f"目标地址未建模，无法校验可写性（{target.hint}）")
    if not small:
        feasibility = "blocked"
    elif target.modeled and target.writable is False:
        feasibility = "blocked"
    elif len(small) >= 2 and bypass_ok and target.modeled and target.writable is True and not target.unset:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="house", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备两个 smallbin 块并填满对应 tcache，使分配走 smallbin。",
            "UAF 改写 smallbin 链尾块的 bk 为栈上 fake chunk - 0x10（占位符）。",
            "连续 malloc 两次：第一次取回正常块，第二次把 fake chunk 当作 smallbin 节点返回。",
        ],
        target_hint=target.hint,
        placeholders={"SMALL": (small[0] if small else "{SMALL}"), "TARGET": target.raw or "{TARGET}"},
        risk_note=risk, reference=reference,
        uses_simulated=[target.sim_id] if target.source == "simulated" and target.sim_id else [],
        missing_simulated=[], missing_templates={},
    )
    apply_issue_effects(ctx, path, ["orphan_free_chunk", "bin_inuse_mismatch", "chunk_bin_mismatch", "chunk_in_multiple_bins", "bin_ref_missing"])
    return path


def _stdout_target(ctx: AnalysisContext) -> tuple[SimulatedAddress | None, bool]:
    stdout = _pick_stdout(ctx)
    return stdout, bool(stdout and stdout.writable)


def _house_of_orange(ctx: AnalysisContext) -> AttackPath:
    path_id = "house_of_orange"
    name = "House of Orange"
    glibc_range = ">= 2.23（2.27+ _IO_vtable_check 加强，降为 partial）"
    reference = "how2heap: house_of_orange.c / house_of_orange（2.24–2.26 变体）；glibc libio/vtable 校验与 sysmalloc"
    risk = (
        "House of Orange 通过覆盖 top.size 触发 sysmalloc，把旧 top 放入 unsorted，再结合 FILE/vtable 伪造与 IO 刷新拿控制流。"
        "2.27+ 的 _IO_vtable_check 加强（需要合法 vtable 区或绕过）；2.35+ 结构变化更大，参考 House of Apple 系列。"
    )
    stdout, writable = _stdout_target(ctx)
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    if stdout is None:
        missing = ["libc_data"]
        missing_templates = {"libc_data": "stdout"}
    version_ok = not ctx.features.stdout_vtable_check  # < 2.27
    conditions = [
        Condition("已建模 _IO_2_1_stdout_（semantic=libc_data）的模拟地址", stdout is not None, stdout.id if stdout else "缺失"),
        Condition("stdout 模拟地址 writable=True", writable, stdout.id if stdout else "无"),
        Condition("glibc < 2.27（无 _IO_vtable_check 加强）", version_ok, ctx.version),
    ]
    blocking: list[str] = []
    if stdout is None:
        blocking.append("缺少 _IO_2_1_stdout_ 的 libc_data 模拟地址：可一键添加模板")
    elif not writable:
        blocking.append(f"stdout 模拟地址 writable=False（{stdout.id}），不可写")
    if stdout is not None and writable and not version_ok:
        blocking.append("_IO_vtable_check 加强（2.27+ 需要合法 vtable 区或绕过校验；House of Orange 整体降为 partial）")
    if stdout is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    elif version_ok:
        feasibility = "feasible"
    else:
        feasibility = "partial"
    path = AttackPath(
        id=path_id, name=name, category="house", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking,
        next_steps=[
            "准备一个 unsorted bin 块并利用写原语覆盖 top.size 为较小值，使下一次 malloc 触发 sysmalloc 把旧 top 放入 unsorted（House of Orange 准备步骤）。",
            "结合 unsorted 写/堆写原语伪造 FILE 结构与 vtable 指针，使 _IO_2_1_stdout_ 相关路径指向受控位置（占位符，不生成结构代码）。",
            "触发 abort/exit/puts 等会刷新或调用 IO 虚表的路径，诱导控制流转移。",
        ],
        target_hint=(f"目标来自 simulated_addresses 的 {stdout.id}" if stdout else ctx.target.hint),
        placeholders={"STDOUT": stdout.id if stdout else "{STDOUT}", "STDOUT_ADDR": stdout.addr if stdout and stdout.addr else "{STDOUT_ADDR}", "Vtable": "{Vtable}"},
        risk_note=risk, reference=reference,
        uses_simulated=[stdout.id] if stdout else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["orphan_free_chunk", "bin_inuse_mismatch", "chunk_bin_mismatch", "chunk_in_multiple_bins", "bin_ref_missing"])
    return path


def _apple_family(
    ctx: AnalysisContext,
    *,
    path_id: str,
    name: str,
    title_short: str,
    reference: str,
    risk: str,
    steps: list[str],
) -> AttackPath:
    glibc_range = ">= 2.35"
    if not ctx.features.house_of_apple:
        return na_path(
            path_id=path_id, name=name, category="house", glibc_range=glibc_range,
            reason=f"{name} 需 glibc >= 2.35（当前 {ctx.version}，版本要求未满足）",
            reference=reference, risk_note=risk, target_hint=ctx.target.hint,
            next_steps=["切换到 2.35+ 并让 _IO_2_1_stdout_ 可写后再评估。"],
            conditions=[Condition("glibc >= 2.35（_IO_wfile_jumps 路径可用）", False, ctx.version)],
        )
    stdout, writable = _stdout_target(ctx)
    missing: list[str] = []
    missing_templates: dict[str, str] = {}
    if stdout is None:
        missing = ["libc_data"]
        missing_templates = {"libc_data": "stdout"}
    conditions = [
        Condition("glibc >= 2.35（_IO_wfile_jumps 路径可用）", True, ctx.version),
        Condition("已建模 _IO_2_1_stdout_（semantic=libc_data）的模拟地址", stdout is not None, stdout.id if stdout else "缺失"),
        Condition("stdout 模拟地址 writable=True", writable, stdout.id if stdout else "无"),
    ]
    blocking: list[str] = []
    if stdout is None:
        blocking.append("缺少 _IO_2_1_stdout_ 的 libc_data 模拟地址：可一键添加模板")
    elif not writable:
        blocking.append(f"stdout 模拟地址 writable=False（{stdout.id}），不可写")
    if stdout is None:
        feasibility = "partial"
    elif not writable:
        feasibility = "blocked"
    else:
        feasibility = "feasible"
    path = AttackPath(
        id=path_id, name=name, category="house", glibc_range=glibc_range,
        feasibility=feasibility, required_conditions=conditions,
        blocking_reasons=blocking, next_steps=steps,
        target_hint=(f"目标来自 simulated_addresses 的 {stdout.id}" if stdout else ctx.target.hint),
        placeholders={"STDOUT": stdout.id if stdout else "{STDOUT}", "STDOUT_ADDR": stdout.addr if stdout and stdout.addr else "{STDOUT_ADDR}", "WIDE_DATA": "{WIDE_DATA}", "VTABLE": "_IO_wfile_jumps（占位，具体偏移以目标 libc 为准）"},
        risk_note=risk, reference=reference,
        uses_simulated=[stdout.id] if stdout else [],
        missing_simulated=missing, missing_templates=missing_templates,
    )
    apply_issue_effects(ctx, path, ["orphan_free_chunk", "bin_inuse_mismatch", "chunk_bin_mismatch", "chunk_in_multiple_bins", "bin_ref_missing"])
    return path


def _house_of_apple(ctx: AnalysisContext) -> AttackPath:
    return _apple_family(
        ctx,
        path_id="house_of_apple",
        name="House of Apple",
        title_short="Apple",
        reference="how2heap: house_of_apple.c；glibc libio: _IO_wfile_jumps / _IO_wfile_overflow",
        risk=(
            "House of Apple 利用 _IO_wfile_jumps 相关调用链与可控 wide_data/_wide_vtable；需 2.35+ 与可写的 FILE 结构。"
            "本工具只判断 stdout 目标可写与版本前提，不生成伪造结构或固定偏移。"
        ),
        steps=[
            "准备可写的 _IO_2_1_stdout_（或其伪造副本），并布置 _wide_data 指向受控区域。",
            "将 vtable 指向 _IO_wfile_jumps 路径，并按目标 libc 组织 _wide_vtable 中的调用槽位（占位符，不生成结构）。",
            "触发 puts/exit/IO 刷新等调用，使控制流经过伪造的 wide vtable 槽位。",
        ],
    )


def _house_of_apple2(ctx: AnalysisContext) -> AttackPath:
    return _apple_family(
        ctx,
        path_id="house_of_apple2",
        name="House of Apple2",
        title_short="Apple2",
        reference="how2heap: house_of_apple2.c；glibc libio: _IO_wfile_jumps + _wide_data 伪造",
        risk=(
            "House of Apple2 通过伪造 _IO_wfile_jumps / _wide_data，让 IO 调用落到可控函数指针。"
            "需要 2.35+ 与可写的 _IO_2_1_stdout_；具体 _wide_data 偏移与调用链依赖目标 libc。"
        ),
        steps=[
            "让 _IO_2_1_stdout_ 的相关字段指向受控的 fake FILE / _wide_data（通过堆写原语，占位符）。",
            "将虚表设置为 _IO_wfile_jumps 并在 _wide_data 中布置 _wide_vtable / 函数槽位（不生成结构代码）。",
            "调用 puts/exit 等触发 IO 操作，使路径经过伪造的 wide vtable 槽位。",
        ],
    )


def _house_of_cat(ctx: AnalysisContext) -> AttackPath:
    return _apple_family(
        ctx,
        path_id="house_of_cat",
        name="House of Cat",
        title_short="Cat",
        reference="how2heap: house_of_cat.c；glibc libio: _IO_wfile_jumps / _IO_wfile_overflow 调用链",
        risk="House of Cat 是 Apple 系列的 _IO_wfile_jumps 利用变体，依赖 2.35+ 可写 FILE 结构与可控 wide vtable；细节随 libc 版本变化。",
        steps=[
            "准备可写的 stdout/FILE 伪造区域，并布置 _wide_data 与 _wide_vtable。",
            "选择会经过 _IO_wfile_overflow 等调用的触发路径（如 puts/exit/IO 刷新）。",
            "按目标 libc 调整字段偏移与调用槽位（占位符，不生成代码）。",
        ],
    )


def _house_of_emma(ctx: AnalysisContext) -> AttackPath:
    return _apple_family(
        ctx,
        path_id="house_of_emma",
        name="House of Emma",
        title_short="Emma",
        reference="how2heap: house_of_emma.c；glibc libio: _IO_wfile_jumps / _IO_wfile_overflow 调用链",
        risk="House of Emma 同属 Apple 系列变体，需要 2.35+ 与可写 FILE 结构/伪造 wide vtable；本工具只做前提推演。",
        steps=[
            "准备可写 FILE 结构与受控 _wide_data/_wide_vtable。",
            "利用 _IO_wfile_jumps/_IO_wfile_overflow 调用链触发伪造函数槽位。",
            "按目标 libc 校准偏移与触发条件（占位符，不生成代码）。",
        ],
    )


def analyze(ctx: AnalysisContext) -> list[AttackPath]:
    return [
        _house_of_force(ctx),
        _house_of_spirit(ctx),
        _house_of_einherjar(ctx),
        _house_of_lore(ctx),
        _house_of_orange(ctx),
        _house_of_apple(ctx),
        _house_of_apple2(ctx),
        _house_of_cat(ctx),
        _house_of_emma(ctx),
    ]
