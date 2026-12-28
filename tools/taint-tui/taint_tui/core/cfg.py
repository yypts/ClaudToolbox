"""Basic-block and intraprocedural CFG construction."""
from __future__ import annotations

from dataclasses import dataclass, field

from .disasm_engine import DecodedInsn
from .model import FunctionInfo

NORETURN_NAMES = {
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "__stack_chk_fail",
    "__assert_fail",
    "__fortify_fail",
    "longjmp",
    "_longjmp",
    "__longjmp_chk",
    "err",
    "errx",
    "verr",
    "verrx",
}


@dataclass
class CFGEdge:
    target: int | None
    kind: str  # fallthrough | jump | branch_taken | return | indirect_jump | noreturn | external
    label: str = ""


@dataclass
class BasicBlock:
    id: int
    start: int
    end: int
    insns: list[DecodedInsn] = field(default_factory=list)
    edges: list[CFGEdge] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)

    @property
    def terminator(self) -> DecodedInsn | None:
        return self.insns[-1] if self.insns else None


@dataclass
class FunctionCFG:
    function_id: str
    entry: int
    end: int
    blocks: list[BasicBlock] = field(default_factory=list)

    def block_at(self, address: int) -> BasicBlock | None:
        for block in self.blocks:
            if block.start <= address < block.end:
                return block
        return None

    def block_index(self, address: int) -> int | None:
        for idx, block in enumerate(self.blocks):
            if block.start == address:
                return idx
        return None

    def successors(self, block: BasicBlock) -> list[BasicBlock]:
        out: list[BasicBlock] = []
        for edge in block.edges:
            if edge.target is None:
                continue
            target = self.block_at(edge.target)
            if target is not None and target not in out:
                out.append(target)
        return out

    def reachable_blocks(self) -> list[BasicBlock]:
        by_start = {b.start: b for b in self.blocks}
        seen: set[int] = set()
        order: list[BasicBlock] = []
        stack = [self.entry]
        while stack:
            addr = stack.pop()
            if addr in seen or addr not in by_start:
                continue
            seen.add(addr)
            block = by_start[addr]
            order.append(block)
            for edge in reversed(block.edges):
                if edge.target in by_start:
                    stack.append(edge.target)
        return order


def build_cfg(func: FunctionInfo, insns: list[DecodedInsn], resolve_call=None) -> FunctionCFG:
    """Partition linearly decoded instructions into basic blocks.

    ``resolve_call`` is an optional callable returning a ResolvedTarget for a
    call instruction; it is used only to recognise noreturn library calls.
    """
    if not insns:
        return FunctionCFG(func.id, func.address, func.address + func.size, [])
    by_addr = {i.address: i for i in insns}
    entry = func.address
    start_addr, end_addr = func.address, func.address + func.size

    def resolved_name(insn: DecodedInsn) -> tuple[str | None, str | None, bool]:
        if resolve_call is None:
            return None, None, False
        try:
            rt = resolve_call(insn)
        except Exception:
            return None, None, False
        return rt.name, rt.kind, rt.kind == "indirect"

    def is_noreturn(insn: DecodedInsn) -> bool:
        name, _, _ = resolved_name(insn)
        return bool(name and name in NORETURN_NAMES)

    def is_terminator_at_end(insn: DecodedInsn) -> bool:
        if insn.is_ret() or insn.is_indirect_jump():
            return True
        if insn.is_conditional_jump() or insn.is_jump():
            return True
        if insn.is_call() and is_noreturn(insn):
            return True
        return False

    leaders: set[int] = {entry}
    for idx, insn in enumerate(insns):
        next_addr = insns[idx + 1].address if idx + 1 < len(insns) else None
        if insn.is_conditional_jump() or insn.is_jump():
            if insn.operands and insn.operands[0].kind == "imm":
                target = insn.operands[0].imm
                if target in by_addr:
                    leaders.add(int(target))
            if next_addr is not None:
                leaders.add(next_addr)
        elif insn.is_ret() or insn.is_indirect_jump():
            if next_addr is not None:
                leaders.add(next_addr)
        elif insn.is_call() and is_noreturn(insn):
            if next_addr is not None:
                leaders.add(next_addr)
        elif insn.mnemonic in (".byte", "ud2", "hlt"):
            if next_addr is not None:
                leaders.add(next_addr)
    leaders = {a for a in leaders if a in by_addr}
    ordered = sorted(leaders)
    blocks: list[BasicBlock] = []
    for bi, leader in enumerate(ordered):
        limit = ordered[bi + 1] if bi + 1 < len(ordered) else end_addr
        b_insns = [i for i in insns if leader <= i.address < limit]
        if not b_insns:
            continue
        blocks.append(BasicBlock(id=bi, start=b_insns[0].address, end=b_insns[-1].address + b_insns[-1].size, insns=b_insns))

    # First pass: record calls and find the terminator (if any).
    for block in blocks:
        for insn in block.insns:
            if insn.is_call():
                name, kind, indirect = resolved_name(insn)
                block.calls.append(
                    {
                        "address": insn.address,
                        "instruction": insn.text,
                        "target": insn.operands[0].imm if insn.is_direct_call() and insn.operands else None,
                        "name": name,
                        "kind": kind or ("indirect" if indirect else "unknown"),
                        "noreturn": bool(name in NORETURN_NAMES),
                    }
                )
        last = block.insns[-1]
        next_block = next((b for b in blocks if b.start == block.end), None)
        edges: list[CFGEdge] = []
        if last.is_conditional_jump():
            target = last.operands[0].imm if last.operands and last.operands[0].kind == "imm" else None
            if target is not None:
                kind = "branch_taken" if target in by_addr else "external"
                edges.append(CFGEdge(int(target), kind, last.text))
            if next_block is not None:
                edges.append(CFGEdge(next_block.start, "fallthrough", "fallthrough"))
        elif last.is_jump():
            if last.is_indirect_jump() or not last.operands or last.operands[0].kind != "imm":
                edges.append(CFGEdge(None, "indirect_jump", last.text))
            else:
                target = int(last.operands[0].imm)
                edges.append(CFGEdge(target, "jump" if target in by_addr else "external", last.text))
        elif last.is_ret():
            edges.append(CFGEdge(None, "return", last.text))
        elif last.is_call() and is_noreturn(last):
            target = last.operands[0].imm if last.is_direct_call() and last.operands else None
            edges.append(CFGEdge(int(target) if target is not None else None, "noreturn", last.text))
        elif last.mnemonic in (".byte", "ud2", "hlt"):
            edges.append(CFGEdge(None, "invalid", last.text))
        elif next_block is not None:
            edges.append(CFGEdge(next_block.start, "fallthrough", "fallthrough"))
        block.edges = edges
    return FunctionCFG(func.id, entry, end_addr, blocks)


def format_cfg_text(cfg: FunctionCFG, func: FunctionInfo, hot_addresses: set[int] | None = None) -> str:
    """Compact plain-text block listing used for quick inspection/export."""
    hot_addresses = hot_addresses or set()
    lines = [f"{func.name} @ 0x{func.address:x}  ({len(cfg.blocks)} blocks, {len(cfg.reachable_blocks())} reachable)"]
    for block in cfg.reachable_blocks():
        mark = " *污点路径*" if any(block.start <= a < block.end for a in hot_addresses) else ""
        lines.append(f"  B{block.id} 0x{block.start:x}-0x{block.end:x}{mark}")
        for edge in block.edges:
            tgt = f"0x{edge.target:x}" if edge.target is not None else "-"
            lines.append(f"      {edge.kind:14s} -> {tgt}  {edge.label}")
        for call in block.calls:
            lines.append(f"      call -> {call.get('name') or 'indirect'} @ 0x{call['address']:x}")
    return "\n".join(lines)
