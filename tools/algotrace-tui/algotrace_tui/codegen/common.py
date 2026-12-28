"""Shared helpers for code-skeleton rendering (text only, never executed)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from string import Template
from typing import Any

from ..core.config import BUILTIN_TEMPLATES_DIR
from ..core.model import CodeSkeleton, ConstantTable, TransformChain, TransformStep

FALLBACK_TEMPLATE = """# ${TITLE}
# 生成骨架：${REASON}
"""


@dataclass
class Draft:
    code: str = ""
    assumptions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    placeholders: list[str] = field(default_factory=list)
    confidence: str = "low"


def load_template(name: str, user_dir: Path | str | None = None) -> str:
    candidates: list[Path] = []
    if user_dir:
        candidates.append(Path(user_dir) / name)
    candidates.append(BUILTIN_TEMPLATES_DIR / name)
    for path in candidates:
        if path.is_file():
            try:
                return path.read_text(encoding="utf-8")
            except Exception:
                continue
    return FALLBACK_TEMPLATE


def render(template_text: str, context: dict[str, Any]) -> str:
    return Template(template_text).safe_substitute({k: str(v) for k, v in context.items()})


def attach_notes(code: str, assumptions: list[str], warnings: list[str]) -> str:
    lines = [code.rstrip(), "", "# ------------------------------------------------------------", "# 生成假设（assumptions）"]
    if assumptions:
        lines.extend(f"# - {a}" for a in assumptions)
    else:
        lines.append("# - （无）")
    lines.append("# 需人工确认 / 警告（warnings）")
    if warnings:
        lines.extend(f"# - {w}" for w in warnings)
    else:
        lines.append("# - 生成的代码仅为骨架，未在目标环境中执行；请与反汇编核对")
    lines.append("")
    return "\n".join(lines)


def make_skeleton(
    skeleton_id: str,
    chain: TransformChain,
    direction: str,
    draft: Draft,
    *,
    assumptions: list[str] | None = None,
    warnings: list[str] | None = None,
) -> CodeSkeleton:
    assumptions = list(assumptions or []) + list(draft.assumptions)
    warnings = list(warnings or []) + list(draft.warnings)
    if not assumptions:
        assumptions = ["输入/输出类型与缓冲区长度按比较点与反汇编推断", "变换常量/表来自静态提取结果"]
    if not warnings:
        warnings = ["生成的代码仅为骨架，未在目标环境中执行；请与反汇编核对"]
    # Stable de-duplication while preserving order.
    assumptions = list(dict.fromkeys(assumptions))
    warnings = list(dict.fromkeys(warnings))
    code = attach_notes(draft.code, assumptions, warnings)
    return CodeSkeleton(
        id=skeleton_id, chain_id=chain.id, direction=direction, language="python",
        code=code, placeholders=list(dict.fromkeys(draft.placeholders)),
        assumptions=assumptions, warnings=warnings, confidence=draft.confidence,
    )


def table_by_id(tables: list[ConstantTable] | dict[str, ConstantTable], table_id: str | None) -> ConstantTable | None:
    if not table_id:
        return None
    if isinstance(tables, dict):
        return tables.get(table_id)
    for table in tables:
        if table.id == table_id:
            return table
    return None


def step_meta(step: TransformStep) -> dict[str, Any]:
    return dict(getattr(step, "_meta", {}) or {})


def step_algorithm(step: TransformStep) -> str | None:
    return getattr(step, "_algorithm", None)


def step_tables(step: TransformStep) -> list[str]:
    return list(getattr(step, "_tables", []) or [])


def step_conf(step: TransformStep) -> str:
    return step.confidence or "low"


def step_title(direction: str, step: TransformStep, chain: TransformChain, total: int) -> str:
    label = {"forward": "正变换骨架", "inverse": "逆运算骨架", "solve": "简单情形解法骨架"}.get(direction, direction)
    return f"algotrace-tui · {label} · 步骤 {step.order}/{total} · {step.kind}"


def key_list(values: bytes | None) -> list[int]:
    if not values:
        return []
    size = 16 if len(values) >= 16 else len(values)
    data = values[:size]
    while len(data) % 4:
        data += b"\x00"
    return [int.from_bytes(data[i : i + 4], "little") for i in range(0, len(data), 4)]


def key_items_expr(values: bytes | None) -> tuple[str, str, list[str]]:
    """Return (items expression, key comment, placeholders)."""
    if values and len(values) >= 16:
        items = ", ".join(f"0x{v:08X}" for v in key_list(values[:16]))
        return items, f"  # 从二进制提取的 {len(values[:16]) * 8}-bit 密钥（4×32-bit，小端）", []
    return ("0x00000000, 0x00000000, 0x00000000, 0x00000000",
            "  # {KEY} 占位：填入从二进制提取的 4×32-bit 小端密钥", ["{KEY}"])


def bytes_expr(values: bytes | None, placeholder: str = "{KEY}") -> tuple[str, str, list[str]]:
    if values:
        return values.hex(), "", []
    return placeholder, f"  # {placeholder} 占位：填入提取到的字节", [placeholder]


def loop_text(loop_info: dict | None) -> str:
    if not loop_info:
        return "无循环信息（可能已内联/展开或单条指令）"
    return (f"iterations={loop_info.get('iterations')}, stride={loop_info.get('stride')}, "
            f"data_unit={loop_info.get('data_unit')}, range={loop_info.get('loop_start')}..{loop_info.get('loop_end')}")


def hexaddr(value: int | None) -> str:
    return f"{value:x}" if value is not None else "?"
