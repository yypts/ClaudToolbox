"""AttackPath structures, analysis context and shared helpers."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..core.consistency import ConsistencyIssue, warning_messages
from ..core.model import Chunk, HeapState, SimulatedAddress
from ..core.version import GlibcFeatures, get_features
from ..hexedit import format_addr, parse_addr
from ..safe_link import encode_u64, protect


@dataclass
class Condition:
    name: str
    satisfied: bool
    detail: str = ""


@dataclass
class AttackPath:
    id: str
    name: str
    category: str
    glibc_range: str
    feasibility: str  # feasible / partial / blocked / not_applicable
    required_conditions: list[Condition]
    blocking_reasons: list[str]
    next_steps: list[str]
    target_hint: str
    placeholders: dict[str, str]
    risk_note: str
    reference: str
    uses_simulated: list[str]
    missing_simulated: list[str]
    missing_templates: dict[str, str] = field(default_factory=dict)


FEASIBILITY_RANK = {"feasible": 0, "partial": 1, "blocked": 2, "not_applicable": 3}
FEASIBILITY_LABEL = {
    "feasible": "feasible",
    "partial": "partial",
    "blocked": "blocked",
    "not_applicable": "not_applicable",
}


@dataclass
class TargetResolution:
    raw: str | None
    addr: int | None
    source: str  # simulated / target_info / unset
    sim_id: str | None
    writable: bool | None
    modeled: bool
    hint: str

    @property
    def unset(self) -> bool:
        return self.source == "unset"

    @property
    def display(self) -> str:
        return self.raw or "{TARGET}"


@dataclass
class AnalysisContext:
    state: HeapState
    features: GlibcFeatures
    issues: list[ConsistencyIssue]
    target: TargetResolution
    paths: list[AttackPath] = field(default_factory=list)

    @property
    def version(self) -> str:
        return self.state.glibc_version


def resolve_target(state: HeapState) -> TargetResolution:
    # Priority: a modeled target_write simulated address with a non-empty addr.
    for sim in state.simulated_addresses:
        if sim.semantic == "target_write" and (sim.addr or "").strip():
            raw = sim.addr.strip()
            return TargetResolution(
                raw=raw,
                addr=parse_addr(raw),
                source="simulated",
                sim_id=sim.id,
                writable=sim.writable,
                modeled=True,
                hint=f"目标来自 simulated_addresses 的 {sim.id}",
            )
    value = state.target_info.get("TARGET")
    if value is not None and str(value).strip():
        raw = str(value).strip()
        return TargetResolution(
            raw=raw,
            addr=parse_addr(raw),
            source="target_info",
            sim_id=None,
            writable=None,
            modeled=False,
            hint="目标来自 target_info 的 TARGET",
        )
    return TargetResolution(
        raw=None,
        addr=None,
        source="unset",
        sim_id=None,
        writable=None,
        modeled=False,
        hint="目标未指定：{TARGET} 占位符尚未替换（可在 target_info 或模拟地址 target_write 中填写）",
    )


def build_context(state: HeapState, issues: list[ConsistencyIssue]) -> AnalysisContext:
    return AnalysisContext(
        state=state,
        features=get_features(state.glibc_version),
        issues=issues,
        target=resolve_target(state),
    )


# ---- shared helpers -------------------------------------------------------

def sims(ctx: AnalysisContext, semantic: str) -> list[SimulatedAddress]:
    return [sim for sim in ctx.state.simulated_addresses if sim.semantic == semantic]


def ids(sims_list: list[SimulatedAddress]) -> list[str]:
    return [sim.id for sim in sims_list]


def has_sim(ctx: AnalysisContext, semantic: str) -> bool:
    return any(sim.semantic == semantic for sim in ctx.state.simulated_addresses)


def fmt_int(value: int | None) -> str:
    return "?" if value is None else f"{value:#x}"


def fd_write_instruction(chunk: Chunk, target_text: str, *, safe_linking: bool, label: str | None = None) -> str:
    """Describe the semantic operation, never executable code.

    The 2.32+ expression is shown even on older versions as a comparison, but
    the text states clearly what the current version actually needs.
    """
    label = label or f"{chunk.id}.fd"
    target = target_text or "{TARGET}"
    pos = parse_addr(chunk.addr)
    target_int = parse_addr(target)
    encoded: int | None = None
    if pos is not None and target_int is not None:
        encoded = protect(pos, target_int)
    if safe_linking:
        base = f"需将 {label} 写为 safe-linking 编码值 ({chunk.id}.addr >> 12) ^ TARGET"
        if encoded is not None:
            return f"{base} = 0x{encoded:x}（小端 {encode_u64(encoded).hex()}）"
        return f"{base}（TARGET 需为可解析地址才能算出结果）"
    base = f"需将 {label} 写为 safe-linking 编码值 ({chunk.id}.addr >> 12) ^ TARGET"
    if encoded is not None:
        enc_text = f"0x{encoded:x}（小端 {encode_u64(encoded).hex()}）"
    else:
        enc_text = "（填入具体地址后可计算）"
    return (
        f"{base} = {enc_text}。注意：当前 glibc 无 safe-linking，实际应直接把 {label} 写为 {target}；"
        f"上面的编码值仅作为切换到 2.32+ 时的对照。"
    )

def target_block_reason(ctx: AnalysisContext, *, allow_unset: bool = False) -> tuple[bool, str | None, str | None]:
    """Return (satisfied, blocking_reason, target_sim_id)."""
    t = ctx.target
    if t.unset:
        if allow_unset:
            return True, None, None
        return False, "未指定目标写入地址：{TARGET} 占位符尚未替换（可在 target_info 或 target_write 模拟地址中填写）", None
    if t.modeled:
        if t.writable is False:
            return False, f"目标地址 writable=False，不可写（{t.hint}）", t.sim_id
        return True, None, t.sim_id
    return False, f"目标地址未建模，无法校验可写性（{t.hint}；可添加 semantic=target_write 的模拟地址）", None


def apply_issue_effects(
    ctx: AnalysisContext,
    path: AttackPath,
    codes: list[str] | set[str],
    *,
    cap: bool = True,
) -> None:
    """Attach relevant warning-level consistency issues to a path.

    Low/info issues never change feasibility.  A warning issue caps a feasible
    path at ``partial`` and is appended to blocking_reasons with its cause.
    """
    msgs = warning_messages(ctx.issues, codes)
    if not msgs:
        return
    for msg in msgs:
        if msg not in path.blocking_reasons:
            path.blocking_reasons.append(f"状态不一致：{msg}")
    if cap and path.feasibility == "feasible":
        path.feasibility = "partial"


def na_path(
    *,
    path_id: str,
    name: str,
    category: str,
    glibc_range: str,
    reason: str,
    reference: str,
    risk_note: str = "",
    next_steps: list[str] | None = None,
    target_hint: str = "",
    uses_simulated: list[str] | None = None,
    missing_simulated: list[str] | None = None,
    missing_templates: dict[str, str] | None = None,
    conditions: list[Condition] | None = None,
    placeholders: dict[str, str] | None = None,
) -> AttackPath:
    return AttackPath(
        id=path_id,
        name=name,
        category=category,
        glibc_range=glibc_range,
        feasibility="not_applicable",
        required_conditions=conditions or [],
        blocking_reasons=[reason],
        next_steps=next_steps or [],
        target_hint=target_hint,
        placeholders=placeholders or {},
        risk_note=risk_note,
        reference=reference,
        uses_simulated=uses_simulated or [],
        missing_simulated=missing_simulated or [],
        missing_templates=missing_templates or {},
    )


def sort_paths(paths: list[AttackPath]) -> list[AttackPath]:
    return sorted(
        paths,
        key=lambda p: (FEASIBILITY_RANK.get(p.feasibility, 9), p.category, p.name, p.id),
    )


def dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def addr(value: int | None) -> str:
    return "{ADDR}" if value is None else format_addr(value)


# Consistency scopes used by multiple modules.
TCACHE_ISSUES = [
    "tcache_count_mismatch", "tcache_overflow", "tcache_missing_key",
    "tcache_in_version", "tcache_disabled_but_nonempty", "orphan_free_chunk",
    "safe_link_unencoded", "bin_inuse_mismatch", "chunk_bin_mismatch",
    "chunk_in_multiple_bins", "bin_ref_missing",
]
FASTBIN_ISSUES = [
    "orphan_free_chunk", "safe_link_unencoded", "bin_inuse_mismatch",
    "chunk_bin_mismatch", "chunk_in_multiple_bins", "bin_ref_missing",
]
BIN_ISSUES = [
    "orphan_free_chunk", "bin_inuse_mismatch", "chunk_bin_mismatch",
    "chunk_in_multiple_bins", "bin_ref_missing", "prev_size_mismatch",
]
STACK_ISSUES = [
    "orphan_free_chunk", "chunk_in_multiple_bins", "chunk_bin_mismatch",
    "bin_ref_missing", "safe_link_unencoded",
]
TOP_ISSUES = ["top_missing", "top_size_abnormal", "top_in_bin", "orphan_free_chunk"]
HOOK_ISSUES = ["sim_duplicate_id", "version_hook_removed"]
