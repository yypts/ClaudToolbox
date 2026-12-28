"""Inverse Python code-skeleton generation (text only; never executed)."""

from __future__ import annotations

from typing import Any

from ..core.model import CodeSkeleton, ConstantTable, TransformChain
from .common import Draft, make_skeleton
from .forward import build_step, generate_forward


def generate_inverse(
    chain: TransformChain,
    tables: list[ConstantTable],
    templates_dir: str | None = None,
    rules: Any = None,
) -> CodeSkeleton | None:
    """Return an inverse skeleton, or None when the chain is non-invertible.

    A hash/CRC step makes the whole chain ``is_invertible='no'``; callers
    (UI/analysis) show the limitations instead of an inverse code area.
    """
    if chain.is_invertible == "no":
        return None
    table_map = {t.id: t for t in tables}
    total = len(chain.steps)
    warnings_chain = [lim for lim in chain.limitations]
    if total == 0:
        code = (
            f"# algotrace-tui · 逆运算骨架 · {chain.id}\n"
            f"# 未识别到变换步骤，无法给出逆运算；请先补全正变换链。\n\n"
            f"def inverse(data: bytes) -> bytes:\n"
            f"    # TODO: 未识别到变换步骤\n"
            f"    raise NotImplementedError(\"变换链未识别，无法生成逆运算\")\n"
        )
        draft = Draft(code=code, assumptions=["未识别到变换步骤，无法推导逆运算"],
                      warnings=["变换链未识别或为空，逆运算骨架仅为占位"], placeholders=[], confidence="low")
        return make_skeleton("code_inv", chain, "inverse", draft, warnings=warnings_chain)
    if total >= 2 and all(str(getattr(s, "_algorithm", "") or "") == "RC4" for s in chain.steps):
        draft = build_step(chain.steps[0], chain, table_map, "inverse", "inverse", 1, total, templates_dir)
        draft.warnings.append("RC4 为对称流密码：逆运算与正变换相同；链中 KSA/PRGA 合并为一个例程")
        return make_skeleton("code_inv", chain, "inverse", draft, warnings=warnings_chain)
    aes_algs = {str(getattr(s, "_algorithm", "") or "") for s in chain.steps}
    if total >= 2 and len(aes_algs) == 1 and next(iter(aes_algs)) in {"AES_CBC", "AES_ECB"}:
        draft = build_step(chain.steps[0], chain, table_map, "inverse", "inverse", 1, total, templates_dir)
        draft.warnings.append("链中多个 AES 相关步骤合并为一个 AES 逆骨架；请按反汇编确认各辅助函数职责")
        return make_skeleton("code_inv", chain, "inverse", draft, warnings=warnings_chain)
    if total == 1:
        draft = build_step(chain.steps[0], chain, table_map, "inverse", "inverse", 1, 1, templates_dir)
        return make_skeleton("code_inv", chain, "inverse", draft, warnings=warnings_chain)

    defs: list[str] = []
    assumptions: list[str] = []
    warnings: list[str] = list(warnings_chain)
    placeholders: list[str] = []
    for idx, step in enumerate(chain.steps, 1):
        name = f"step_{idx}_inv"
        draft = build_step(step, chain, table_map, name, "inverse", idx, total, templates_dir)
        defs.append(draft.code.rstrip())
        assumptions.extend(draft.assumptions)
        warnings.extend(draft.warnings)
        placeholders.extend(draft.placeholders)
    lines = [f"# 多步变换链逆运算：按逆序执行每个步骤的逆运算（共 {total} 步）",
             f"# {chain.id} · detected_algorithm={chain.detected_algorithm or 'multi_stage'}", ""]
    lines.extend("\n\n".join(defs).splitlines())
    lines.extend(["", "def inverse(data: bytes) -> bytes:",
                  "    # 逆序执行：最后一步的逆 → ... → 第一步的逆"])
    for idx in range(total, 0, -1):
        lines.append(f"    data = step_{idx}_inv(data)")
    lines.append("    return data")
    draft = Draft(code="\n".join(lines) + "\n",
                  assumptions=assumptions + ["逆运算按正变换链的逆序组合；中间类型变化需人工检查"],
                  warnings=warnings + ["多步链逆序组合基于已识别步骤；若链不完整，逆运算也会不完整"],
                  placeholders=list(dict.fromkeys(placeholders)), confidence="medium")
    return make_skeleton("code_inv", chain, "inverse", draft, warnings=warnings_chain)


def inverse_skeleton_or_none(chain, tables, templates_dir=None, rules=None):
    return generate_inverse(chain, tables, templates_dir, rules)
