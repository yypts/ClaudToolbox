"""Intraprocedural basic blocks, CFG edges and natural loops."""

from __future__ import annotations

from dataclasses import dataclass, field

from .disasm_engine import Disassembly, Instruction


@dataclass
class BasicBlock:
    id: int
    start: int
    end: int
    instructions: list[Instruction] = field(default_factory=list)
    successors: list[int] = field(default_factory=list)
    predecessors: list[int] = field(default_factory=list)

    @property
    def last(self) -> Instruction | None:
        return self.instructions[-1] if self.instructions else None


@dataclass
class FunctionCFG:
    start: int
    end: int
    name: str
    blocks: list[BasicBlock]
    by_start: dict[int, BasicBlock]

    def block_of(self, address: int) -> BasicBlock | None:
        for block in self.blocks:
            if block.start <= address < block.end:
                return block
        return None


@dataclass
class Loop:
    header: BasicBlock
    latches: list[BasicBlock]
    blocks: list[BasicBlock]
    instructions: list[Instruction]

    @property
    def start(self) -> int:
        return min(b.start for b in self.blocks)

    @property
    def end(self) -> int:
        return max(b.end for b in self.blocks)

    @property
    def block_ids(self) -> set[int]:
        return {b.id for b in self.blocks}

    def contains(self, address: int) -> bool:
        return any(b.start <= address < b.end for b in self.blocks)


def build_cfg(view: Disassembly, start: int, end: int, name: str | None = None) -> FunctionCFG:
    func_insns = [i for i in view.instructions if start <= i.address < end]
    if not func_insns:
        return FunctionCFG(start=start, end=end, name=name or view.function_name(start), blocks=[], by_start={})
    addresses = {i.address for i in func_insns}
    leaders: set[int] = {func_insns[0].address}
    for insn in func_insns:
        if insn.is_jump or insn.is_call or insn.is_ret:
            nxt = insn.address + insn.size
            if nxt in addresses:
                leaders.add(nxt)
            target = insn.branch_target if insn.is_jump else insn.call_target
            if target in addresses:
                leaders.add(target)
        # Also split at jump targets referenced by computed jumps / switch tables.
    ordered = sorted(leaders)
    blocks: list[BasicBlock] = []
    for idx, leader in enumerate(ordered):
        next_leader = ordered[idx + 1] if idx + 1 < len(ordered) else end
        block_insns = [i for i in func_insns if leader <= i.address < next_leader]
        if not block_insns:
            continue
        block = BasicBlock(id=len(blocks), start=leader, end=next_leader, instructions=block_insns)
        blocks.append(block)
    by_start = {b.start: b for b in blocks}
    # Also allow lookup by any instruction address.
    for block in blocks:
        for insn in block.instructions:
            by_start.setdefault(insn.address, block)
    for block in blocks:
        last = block.last
        if last is None:
            continue
        next_block = by_start.get(block.end)
        if last.is_ret:
            continue
        if last.is_jump:
            target_block = None
            if last.branch_target is not None and last.branch_target in addresses:
                target_block = by_start.get(last.branch_target)
            elif last.operands:
                # x86-64 style table jump: indirect, no single successor.
                target_block = None
            if target_block is not None:
                _add_edge(block, target_block)
            if last.is_cond_jump and next_block is not None:
                _add_edge(block, next_block)
            elif target_block is None and next_block is not None and not last.is_cond_jump:
                # Unknown indirect jump: keep fallthrough conservatively.
                _add_edge(block, next_block)
        else:
            if next_block is not None:
                _add_edge(block, next_block)
    return FunctionCFG(start=start, end=end, name=name or view.function_name(start), blocks=blocks, by_start=by_start)


def _add_edge(src: BasicBlock, dst: BasicBlock) -> None:
    if dst.id not in src.successors:
        src.successors.append(dst.id)
    if src.id not in dst.predecessors:
        dst.predecessors.append(src.id)


def compute_dominators(cfg: FunctionCFG) -> dict[int, set[int]]:
    """Classic iterative dominator sets (function-local, small graphs)."""
    all_ids = {b.id for b in cfg.blocks}
    if not cfg.blocks:
        return {}
    entry = cfg.blocks[0]
    # Only reachable blocks participate; unreachable blocks get empty sets.
    reachable: set[int] = set()
    stack = [entry.id]
    by_id = {b.id: b for b in cfg.blocks}
    while stack:
        bid = stack.pop()
        if bid in reachable:
            continue
        reachable.add(bid)
        stack.extend(by_id[bid].successors)
    dom: dict[int, set[int]] = {bid: (set(reachable) if bid in reachable else set()) for bid in all_ids}
    dom[entry.id] = {entry.id}
    changed = True
    while changed:
        changed = False
        for bid in sorted(reachable):
            if bid == entry.id:
                continue
            preds = [p for p in by_id[bid].predecessors if p in reachable]
            if not preds:
                new = {bid}
            else:
                new = set.intersection(*(dom[p] for p in preds)) | {bid}
            if new != dom[bid]:
                dom[bid] = new
                changed = True
    return dom


def _find_loops_with_doms(cfg: FunctionCFG) -> list[Loop]:
    block_by_id = {b.id: b for b in cfg.blocks}
    dom = compute_dominators(cfg)
    latches_by_header: dict[int, list[BasicBlock]] = {}
    for block in cfg.blocks:
        for succ_id in block.successors:
            succ = block_by_id.get(succ_id)
            if succ is None:
                continue
            # Standard back edge: successor dominates the source block.
            if succ.id in dom.get(block.id, set()):
                latches_by_header.setdefault(succ.id, []).append(block)

    loops: list[Loop] = []
    for header_id, latches in latches_by_header.items():
        header = block_by_id[header_id]
        body_ids: set[int] = {header_id}
        stack = [latch.id for latch in latches if latch.id != header_id]
        while stack:
            current = stack.pop()
            if current in body_ids:
                continue
            body_ids.add(current)
            for pred_id in block_by_id[current].predecessors:
                if pred_id != header_id and pred_id not in body_ids:
                    stack.append(pred_id)
        body = [block_by_id[i] for i in sorted(body_ids)]
        if not all(header_id in dom.get(b.id, set()) for b in body):
            continue
        insns: dict[int, Instruction] = {}
        for block in body:
            for insn in block.instructions:
                insns[insn.address] = insn
        loops.append(Loop(header=header, latches=list(latches), blocks=body,
                          instructions=[insns[a] for a in sorted(insns)]))
    loops.sort(key=lambda lp: (lp.start, lp.end - lp.start))
    return loops


def find_loops(cfg: FunctionCFG) -> list[Loop]:
    return _find_loops_with_doms(cfg)


def _reachable(block_by_id: dict[int, BasicBlock], start: BasicBlock, cfg: FunctionCFG, exclude: set[int] | None = None) -> set[int]:
    seen: set[int] = set()
    stack = [start.id]
    while stack:
        bid = stack.pop()
        if bid in seen or (exclude and bid in exclude):
            continue
        seen.add(bid)
        block = block_by_id.get(bid)
        if block:
            stack.extend(block.successors)
    return seen


def _dominates(block_by_id: dict[int, BasicBlock], a: BasicBlock, b: BasicBlock, cfg: FunctionCFG) -> bool:
    # Simple iterative dominator computation (function-local, small graphs).
    all_ids = set(block_by_id)
    entry_id = cfg.blocks[0].id if cfg.blocks else None
    if entry_id is None:
        return False
    dom: dict[int, set[int]] = {i: set(all_ids) for i in all_ids}
    dom[entry_id] = {entry_id}
    changed = True
    while changed:
        changed = False
        for bid in all_ids:
            if bid == entry_id:
                continue
            preds = block_by_id[bid].predecessors
            if not preds:
                new = {bid}
            else:
                new = set.intersection(*(dom[p] for p in preds)) | {bid}
            if new != dom[bid]:
                dom[bid] = new
                changed = True
    return a.id in dom.get(b.id, set())


def all_function_cfgs(view: Disassembly) -> list[FunctionCFG]:
    return [
        build_cfg(view, entry.start, entry.end, entry.name)
        for entry in view.function_entries
    ]
