"""Human-readable formatting for canonical stack offsets."""
from __future__ import annotations

from ..core.rules import ABIProfile
from .symexec import Expr, ExprState


def format_delta(base: str, delta: int) -> str:
    if delta == 0:
        return base
    if delta > 0:
        return f"{base}+0x{delta:x}"
    return f"{base}-0x{-delta:x}"


def format_stack_offset(canonical: int, expr_state: ExprState | None, abi: ABIProfile, arch: str) -> str:
    if expr_state is not None:
        fp = expr_state.get_reg(abi.frame_pointer, arch)
        if fp.is_stack:
            return format_delta(abi.frame_pointer, canonical - fp.val)
        sp = expr_state.get_reg(abi.stack_pointer, arch)
        if sp.is_stack:
            return format_delta(abi.stack_pointer, canonical - sp.val)
    return f"stack:{canonical:+#x}"


def format_expr(expr: Expr, expr_state: ExprState, abi: ABIProfile, arch: str) -> str:
    if expr.is_stack:
        return format_stack_offset(expr.val, expr_state, abi, arch)
    if expr.is_const:
        if 0 <= expr.val <= 9:
            return str(expr.val)
        if expr.val < 0:
            return f"-0x{-expr.val:x}"
        return f"0x{expr.val:x}"
    return "?"
