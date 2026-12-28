"""Taint state shared by propagation and sink detection."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Callable, Iterable

from ..core.model import PropagationStep, confidence_rank, lower_confidence
from ..core.rules import ABIProfile
from .symexec import ExprState, canonical_reg, entry_expr_state, reg_width

MAX_TRACE_DEFAULT = 64
MAX_BRANCHES = 12
MAX_LABELS_PER_REG = 24
MAX_FLAGS = 24
MAX_INTERVALS = 384


@dataclass(frozen=True)
class TaintLabel:
    source_id: str
    offset: int | None
    confidence: str = "high"
    trace: tuple[PropagationStep, ...] = ()
    branches: tuple[str, ...] = ()
    chain: tuple[str, ...] = ()
    flags: frozenset[str] = frozenset()
    depth: int = 0
    cross_count: int = 0

    def key(self) -> tuple:
        return (
            self.source_id,
            self.offset,
            self.confidence,
            self.flags,
            self.branches,
            self.chain,
            self.cross_count,
        )

    def with_flag(self, flag: str, confidence: str | None = None) -> "TaintLabel":
        conf = self.confidence
        if confidence is not None:
            conf = min([conf, confidence], key=confidence_rank)
        return replace(self, flags=self.flags | {flag}, confidence=conf)

    def with_offset(self, offset: int | None) -> "TaintLabel":
        return replace(self, offset=offset)


def prefer_label(a: TaintLabel, b: TaintLabel) -> TaintLabel:
    if a.key() == b.key():
        # Same semantic label: prefer the higher confidence / longer trace
        # deterministically when the semantic confidence is unchanged.
        if len(b.trace) > len(a.trace) and b.trace[: len(a.trace)] == a.trace:
            return b
        return a
    if confidence_rank(b.confidence) > confidence_rank(a.confidence):
        return b
    return a


def append_step(label: TaintLabel, step: PropagationStep, max_steps: int = MAX_TRACE_DEFAULT) -> TaintLabel:
    if len(label.trace) >= max_steps:
        if "trace_truncated" in label.flags:
            return label
        return replace(
            label,
            flags=label.flags | {"trace_truncated"},
            confidence=min(label.confidence, "low", key=confidence_rank),
        )
    return replace(label, trace=label.trace + (step,))


def add_branch(label: TaintLabel, summary: str, max_branches: int = MAX_BRANCHES) -> TaintLabel:
    flags = set(label.flags)
    flags.add("branch")
    branches = list(label.branches)
    overflow = False
    if summary not in branches:
        if len(branches) < max_branches:
            branches.append(summary)
        else:
            overflow = True
            flags.add("branch_truncated")
    conf = label.confidence
    if "branch" not in label.flags:
        conf = lower_confidence(conf, 1)
    if overflow:
        conf = lower_confidence(conf, 1)
    return replace(label, flags=frozenset(flags), branches=tuple(branches), confidence=conf)


@dataclass(frozen=True)
class StackInterval:
    start: int
    end: int
    label: TaintLabel
    origin: str = "copy"  # source_range | copy

    def key(self) -> tuple:
        return (self.start, self.end, self.origin, self.label.key())


@dataclass
class TaintState:
    expr: ExprState = field(default_factory=ExprState)
    regs: dict[str, dict[tuple, TaintLabel]] = field(default_factory=dict)
    stack: list[StackInterval] = field(default_factory=list)
    flags: dict[tuple, TaintLabel] = field(default_factory=dict)
    overflow: bool = False
    max_trace: int = MAX_TRACE_DEFAULT

    def clone(self) -> "TaintState":
        return TaintState(
            expr=self.expr.clone(),
            regs={r: dict(labels) for r, labels in self.regs.items()},
            stack=list(self.stack),
            flags=dict(self.flags),
            overflow=self.overflow,
            max_trace=self.max_trace,
        )

    # -- registers -------------------------------------------------------
    def _put_reg(self, canon: str, label: TaintLabel, cap: int = MAX_LABELS_PER_REG) -> None:
        bucket = self.regs.setdefault(canon, {})
        k = label.key()
        if k in bucket:
            bucket[k] = prefer_label(bucket[k], label)
            return
        if len(bucket) >= cap:
            self.overflow = True
            return
        bucket[k] = label

    def add_reg_label(self, reg: str | None, label: TaintLabel, arch: str, cap: int = MAX_LABELS_PER_REG) -> None:
        canon = canonical_reg(reg, arch)
        if canon is None or canon in ("xzr", "zero", "wzr"):
            return
        self._put_reg(canon, label, cap)

    def add_reg_labels(self, reg: str | None, labels: Iterable[TaintLabel], arch: str, cap: int = MAX_LABELS_PER_REG) -> None:
        for label in labels:
            self.add_reg_label(reg, label, arch, cap)

    def write_reg_labels(
        self,
        reg: str | None,
        labels: Iterable[TaintLabel],
        arch: str,
        bits: int,
        access_bits: int | None = None,
        cap: int = MAX_LABELS_PER_REG,
    ) -> None:
        canon = canonical_reg(reg, arch)
        if canon is None or canon in ("xzr", "zero", "wzr"):
            return
        width = reg_width(reg or canon, arch, bits)
        ab = access_bits if access_bits is not None else width
        zero_ext = arch == "x86_64" and ab == 32
        existing = list(self.regs.get(canon, {}).values()) if not (ab >= width or zero_ext) else []
        new_bucket: dict[tuple, TaintLabel] = {}
        for label in list(existing) + list(labels):
            if label.key() in new_bucket:
                new_bucket[label.key()] = prefer_label(new_bucket[label.key()], label)
            elif len(new_bucket) < cap:
                new_bucket[label.key()] = label
            else:
                self.overflow = True
        if new_bucket:
            self.regs[canon] = new_bucket
        else:
            self.regs.pop(canon, None)

    def get_reg_labels(self, reg: str | None, arch: str) -> list[TaintLabel]:
        canon = canonical_reg(reg, arch)
        if canon is None or canon in ("xzr", "zero", "wzr"):
            return []
        return list(self.regs.get(canon, {}).values())

    def clear_reg(self, reg: str | None, arch: str) -> None:
        canon = canonical_reg(reg, arch)
        if canon is not None:
            self.regs.pop(canon, None)

    def clobber_caller_saved(self, abi: ABIProfile, arch: str) -> None:
        keep = {abi.stack_pointer, abi.frame_pointer}
        for reg in abi.caller_saved:
            canon = canonical_reg(reg, arch)
            if canon and canon not in keep:
                self.regs.pop(canon, None)
                self.expr.regs.pop(canon, None)
        # The return register is caller-saved unless the ABI forgot it.
        ret = canonical_reg(abi.return_reg, arch)
        if ret and ret not in keep:
            self.regs.pop(ret, None)

    # -- stack -----------------------------------------------------------
    def add_stack_interval(
        self,
        start: int,
        end: int,
        label: TaintLabel,
        origin: str = "copy",
        cap: int = MAX_INTERVALS,
    ) -> None:
        if end <= start:
            return
        interval = StackInterval(start, end, label, origin)
        existing = next((i for i in self.stack if i.key() == interval.key()), None)
        if existing is not None:
            if confidence_rank(label.confidence) > confidence_rank(existing.label.confidence):
                self.stack[self.stack.index(existing)] = interval
            return
        if len(self.stack) >= cap:
            self.overflow = True
            return
        self.stack.append(interval)

    def write_stack_labels(self, addr: int, labels: Iterable[TaintLabel], size: int, origin: str = "copy") -> None:
        size = max(1, size)
        for label in labels:
            self.add_stack_interval(addr, addr + size, label, origin)

    def query_stack(self, addr: int, size: int, origin_preference: str | None = "source_range") -> list[TaintLabel]:
        size = max(1, size)
        end = addr + size
        hits = [i for i in self.stack if i.start < end and i.end > addr]
        if not hits:
            return []
        if origin_preference:
            preferred = [i for i in hits if i.origin == origin_preference]
            if preferred:
                hits = preferred
        out: dict[tuple, TaintLabel] = {}
        for interval in hits:
            delta = max(0, addr - interval.start)
            off = interval.label.offset + delta if interval.label.offset is not None else None
            derived = interval.label.with_offset(off)
            out[derived.key()] = prefer_label(out.get(derived.key(), derived), derived)
        return list(out.values())

    # -- flags -----------------------------------------------------------
    def add_flag_label(self, label: TaintLabel, cap: int = MAX_FLAGS) -> None:
        if label.key() not in self.flags:
            if len(self.flags) >= cap:
                self.overflow = True
                return
            self.flags[label.key()] = label

    def get_flag_labels(self) -> list[TaintLabel]:
        return list(self.flags.values())

    # -- generic ---------------------------------------------------------
    def all_labels(self) -> list[TaintLabel]:
        out: list[TaintLabel] = []
        for bucket in self.regs.values():
            out.extend(bucket.values())
        out.extend(self.flags.values())
        out.extend(i.label for i in self.stack)
        return out

    def has_taint(self) -> bool:
        return bool(self.regs or self.stack or self.flags)

    def discard_taint(self) -> None:
        self.regs.clear()
        self.stack.clear()
        self.flags.clear()

    def map_labels(self, fn: Callable[[TaintLabel], TaintLabel]) -> "TaintState":
        new_regs: dict[str, dict[tuple, TaintLabel]] = {}
        for reg, bucket in self.regs.items():
            nb: dict[tuple, TaintLabel] = {}
            for label in bucket.values():
                nl = fn(label)
                k = nl.key()
                if k in nb:
                    nb[k] = prefer_label(nb[k], nl)
                elif len(nb) < MAX_LABELS_PER_REG:
                    nb[k] = nl
                else:
                    self.overflow = True
            if nb:
                new_regs[reg] = nb
        new_stack: list[StackInterval] = []
        seen_stack: dict[tuple, StackInterval] = {}
        for interval in self.stack:
            ni = StackInterval(interval.start, interval.end, fn(interval.label), interval.origin)
            k = ni.key()
            if k in seen_stack:
                seen_stack[k] = prefer_label_interval(seen_stack[k], ni)
            elif len(new_stack) < MAX_INTERVALS:
                seen_stack[k] = ni
                new_stack.append(ni)
            else:
                self.overflow = True
        new_flags: dict[tuple, TaintLabel] = {}
        for label in self.flags.values():
            nl = fn(label)
            k = nl.key()
            if k in new_flags:
                new_flags[k] = prefer_label(new_flags[k], nl)
            elif len(new_flags) < MAX_FLAGS:
                new_flags[k] = nl
            else:
                self.overflow = True
        self.regs = new_regs
        self.stack = new_stack
        self.flags = new_flags
        return self

    def join(self, other: "TaintState") -> "TaintState":
        merged = self.clone()
        merged.expr = self.expr.join(other.expr)
        regs: dict[str, dict[tuple, TaintLabel]] = {r: dict(b) for r, b in self.regs.items()}
        for reg, bucket in other.regs.items():
            nb = regs.setdefault(reg, {})
            for k, label in bucket.items():
                if k in nb:
                    nb[k] = prefer_label(nb[k], label)
                elif len(nb) < MAX_LABELS_PER_REG:
                    nb[k] = label
                else:
                    merged.overflow = True
        intervals: list[StackInterval] = list(self.stack)
        seen = {i.key(): i for i in intervals}
        for interval in other.stack:
            k = interval.key()
            if k in seen:
                idx = intervals.index(seen[k])
                chosen = prefer_label_interval(seen[k], interval)
                intervals[idx] = chosen
                seen[k] = chosen
            elif len(intervals) < MAX_INTERVALS:
                intervals.append(interval)
                seen[k] = interval
            else:
                merged.overflow = True
        flags: dict[tuple, TaintLabel] = dict(self.flags)
        for k, label in other.flags.items():
            if k in flags:
                flags[k] = prefer_label(flags[k], label)
            elif len(flags) < MAX_FLAGS:
                flags[k] = label
            else:
                merged.overflow = True
        merged.regs = regs
        merged.stack = intervals
        merged.flags = flags
        merged.overflow = merged.overflow or other.overflow
        return merged

    def semantic_key(self) -> tuple:
        regs = tuple(sorted((r, tuple(sorted(b.keys()))) for r, b in self.regs.items()))
        stack = tuple(sorted(i.key() for i in self.stack))
        flags = tuple(sorted(self.flags.keys()))
        expr_regs = tuple(sorted((r, e.kind, e.val) for r, e in self.expr.regs.items()))
        expr_stack = tuple(sorted((k[0], k[1], e.kind, e.val) for k, e in self.expr.stack.items()))
        return (regs, stack, flags, expr_regs, expr_stack, self.overflow)


def prefer_label_interval(a: StackInterval, b: StackInterval) -> StackInterval:
    chosen = prefer_label(a.label, b.label)
    return StackInterval(a.start, a.end, chosen, a.origin)


def probe_interval_origin(intervals: list[StackInterval], addr: int, size: int = 1) -> str | None:
    for interval in intervals:
        if interval.start < addr + size and interval.end > addr:
            return interval.origin
    return None


HARD_FLAGS = frozenset(
    {"alias", "heap", "unresolved", "indirect", "argv", "loop", "trace_truncated", "state_truncated"}
)
SOFT_FLAGS = frozenset(
    {
        "conservative_op",
        "unknown_size",
        "format_dynamic",
        "return_merged",
        "unknown_fd",
        "branch_truncated",
        "internal_truncated",
        "cross_func",
    }
)


def apply_flag(label: TaintLabel, flag: str) -> TaintLabel:
    """Attach a limitation flag and conservatively lower confidence."""
    if flag in label.flags:
        return label
    conf = label.confidence
    if flag in HARD_FLAGS:
        conf = "low"
    elif flag in SOFT_FLAGS:
        conf = lower_confidence(conf, 1)
    return replace(label, flags=label.flags | {flag}, confidence=conf)
