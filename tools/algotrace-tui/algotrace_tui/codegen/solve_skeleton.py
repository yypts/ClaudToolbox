"""Solver-skeleton generation for simple, fully reversible chains only.

The generated code is a text artefact.  The tool never runs it, never solves
the challenge and never emits a flag.  Conditions: chain is fully invertible,
has at most two steps, every step is one of XOR(byte)/ADD/SUB/ROTATE/PERMUTE,
and a target literal was extracted from the compare point.
"""

from __future__ import annotations

from typing import Any

from ..core.model import CodeSkeleton, ComparePoint, ConstantTable, TransformChain, TransformStep
from .common import Draft, load_template, make_skeleton, render, table_by_id, step_meta


def _table_values(step: TransformStep, tables: dict[str, ConstantTable]) -> list[int] | None:
    meta = step_meta(step)
    table = table_by_id(tables, meta.get("table_id") or (getattr(step, "_tables", []) or [None])[0])
    if table is None or table.kind != "permutation" or not table.values:
        return None
    values = list(table.values)
    if values and min(values) == 1 and sorted(values) == list(range(1, len(values) + 1)):
        values = [v - 1 for v in values]
    if sorted(values) != list(range(len(values))):
        return None
    return values


def _inverse_line(step: TransformStep, tables: dict[str, ConstantTable], data_var: str, indent: str, key_var: str | None = None) -> tuple[str | None, list[str]]:
    """Return a Python line that inverse-transforms `data_var` in place, or None."""
    meta = step_meta(step)
    unit = int(meta.get("unit") or 1)
    if step.kind == "xor":
        if unit != 1:
            return None, ["XOR 数据单元不是 1 字节，跳过解法骨架"]
        key = meta.get("key_imm")
        if key is None or meta.get("runtime_key"):
            if key_var is None:
                return None, ["XOR 密钥未知/运行时生成"]
            return f"{indent}{data_var} = bytes(b ^ {key_var} for b in {data_var})", []
        return f"{indent}{data_var} = bytes(b ^ 0x{int(key) & 0xFF:02x} for b in {data_var})", []
    if step.kind in {"add", "sub"}:
        if unit != 1:
            return None, ["ADD/SUB 数据单元不是 1 字节"]
        key = meta.get("key_imm")
        if key is None:
            return None, ["ADD/SUB 常量未知"]
        op = "-" if step.kind == "add" else "+"
        return f"{indent}{data_var} = bytes((b {op} 0x{int(key) & 0xFF:02x}) & 0xff for b in {data_var})", []
    if step.kind == "rotate":
        if unit != 1 or meta.get("key_imm") is None:
            return None, ["仅支持单字节循环移位"]
        amount = int(meta["key_imm"]) % 8
        direction = meta.get("direction", "rol")
        inv_dir = "ror" if direction in {"rol", "rcl"} else "rol"
        return f"{indent}{data_var} = bytes((((b >> {amount}) | (b << ({8} - {amount}))) & 0xff) if {inv_dir} == 'ror' else (((b << {amount}) | (b >> ({8} - {amount}))) & 0xff) for b in {data_var})", []
    if step.kind == "permute":
        values = _table_values(step, tables)
        if values is None:
            return None, ["置换表未提取或不是完整 0-based 置换"]
        return f"{indent}{data_var} = _unpermute({data_var})", []
    return None, [f"步骤 {step.kind} 不在简单解法骨架范围内"]


def generate_solve(
    chain: TransformChain,
    compare: ComparePoint | None,
    tables: list[ConstantTable],
    rules: Any = None,
) -> CodeSkeleton | None:
    if chain.is_invertible != "yes":
        return None
    if not chain.steps or len(chain.steps) > 2:
        return None
    if compare is None or not compare.target_literal:
        return None
    try:
        target = bytes.fromhex(compare.target_literal)
    except ValueError:
        return None
    table_map = {t.id: t for t in tables}

    simple_steps = [s for s in chain.steps if s.kind in {"xor", "add", "sub", "rotate", "permute"}]
    if len(simple_steps) != len(chain.steps):
        return None
    unknown_xor_keys = [
        s for s in simple_steps
        if s.kind == "xor" and (step_meta(s).get("runtime_key") or step_meta(s).get("key_imm") is None)
    ]
    if len(unknown_xor_keys) > 1:
        return None
    for step in simple_steps:
        if step.kind == "xor" and int(step_meta(step).get("unit") or 1) != 1:
            return None
        if step.kind in {"add", "sub"} and int(step_meta(step).get("unit") or 1) != 1:
            return None
        if step.kind == "rotate" and int(step_meta(step).get("unit") or 1) != 1:
            return None

    # Single-step XOR always gets the classic 256-key brute-force skeleton,
    # even when the immediate is known, so the user can confirm the key.
    if len(simple_steps) == 1 and simple_steps[0].kind == "xor":
        step = simple_steps[0]
        meta = step_meta(step)
        known = "" if meta.get("key_imm") is None else f"（静态提取 key={int(meta['key_imm']):#x}，仍保留爆破骨架供交叉验证）"
        ctx = {
            "TITLE": f"algotrace-tui · 简单情形解法骨架 · {chain.id}",
            "DESCRIPTION": f"单字节 XOR 循环，目标密文来自比较点 {compare.id}{known}",
            "TARGET_HEX": target.hex(),
        }
        code = render(load_template("solve_xor.py.tmpl"), ctx)
        draft = Draft(
            code=code,
            assumptions=["链只有一步单字节 XOR，XOR 自逆，密钥空间 256",
                         f"TARGET 由比较点 {compare.id} 的目标字面量提取（{len(target)} 字节）",
                         "字符可打印过滤仅作启发式，真实输入格式可能包含不可打印字节"],
            warnings=["仅适用于 is_invertible=yes 且变换链 ≤ 2 步的简单情形",
                      "若存在未识别的第二轮变换/校验，本骨架不会得到正确结果",
                      "若已知输入格式（如 flag{...}），请自行增加过滤条件"],
            placeholders=[], confidence="medium",
        )
        sk = make_skeleton("code_solve", chain, "solve", draft, warnings=chain.limitations)
        return sk

    # General 1-2 step byte-wise simple inverse skeleton (known keys, or one
    # unknown 8-bit XOR key brute-forced).
    has_perm = any(s.kind == "permute" for s in simple_steps)
    const_lines: list[str] = [f"TARGET = bytes.fromhex(\"{target.hex()}\")"]
    for step in simple_steps:
        if step.kind != "permute":
            continue
        values = _table_values(step, table_map)
        if values is None:
            return None
        const_lines.append("PERM = [" + ", ".join(str(v) for v in values) + "]")
        const_lines.append("INV = [0] * len(PERM)")
        const_lines.append("for _i, _p in enumerate(PERM):")
        const_lines.append("    INV[_p] = _i")
    helper = (
        "def _unpermute(data: bytes) -> bytes:\n"
        "    if not PERM:\n        return data\n"
        "    block = len(PERM)\n"
        "    out = bytearray(data)\n"
        "    for base in range(0, len(data) - len(data) % block, block):\n"
        "        for i in range(block):\n"
        "            out[base + INV[i]] = data[base + i]\n"
        "    return bytes(out)\n"
    ) if has_perm else ""

    body: list[str] = []
    indent = "        " if unknown_xor_keys else "    "
    if unknown_xor_keys:
        body.append("    for key in range(256):")
    if has_perm:
        body.append(f"{indent}data = TARGET")
    else:
        body.append(f"{indent}data = TARGET")
    ok = True
    reasons: list[str] = []
    for step in reversed(simple_steps):
        key_var = "key" if (step.kind == "xor" and step in unknown_xor_keys) else None
        line, why = _inverse_line(step, table_map, "data", indent, key_var=key_var)
        if line is None:
            ok = False
            reasons.extend(why)
            break
        body.append(line)
    if not ok:
        return None
    if unknown_xor_keys:
        body.append(f"{indent}if all(32 <= c < 127 for c in data):")
        body.append(f"{indent}    print(f\"key={{key:#x}}, candidate={{data!r}}\")")
    else:
        body.append("    if all(32 <= c < 127 for c in data):")
        body.append("        print(f\"candidate={data!r}\")")
        body.append("    else:")
        body.append("        print(f\"candidate(hex)={data.hex()}\")")
    code = (
        f"# algotrace-tui · 简单情形解法骨架 · {chain.id}\n"
        f"# 自动识别：{len(simple_steps)} 步简单可逆变换（{', '.join(s.kind for s in simple_steps)}）\n"
        f"# 仅适用于 is_invertible=yes 且变换链 ≤ 2 步的简单情形；本工具不执行此代码。\n\n"
        + "\n".join(const_lines) + "\n\n"
        + (helper + "\n" if helper else "")
        + "def solve():\n"
        + "\n".join(body) + "\n\n"
        + "if __name__ == \"__main__\":\n    solve()\n"
    )
    # Fix indentation for lines inside the brute-force loop that were built
    # with 4 spaces instead of 8.
    if unknown_xor_keys:
        fixed: list[str] = []
        in_loop = False
        for line in code.splitlines():
            if line.strip() == "for key in range(256):":
                in_loop = True
                fixed.append(line)
                continue
            if in_loop and line.startswith("    ") and not line.startswith("        ") and line.strip() and not line.startswith("    if all"):
                fixed.append("    " + line)
            elif in_loop and line.startswith("    if all"):
                fixed.append("    " + line)
            else:
                fixed.append(line)
            if in_loop and line.startswith("if __name__"):
                in_loop = False
        code = "\n".join(fixed) + "\n"
    assumptions = ["所有步骤均在简单字节级可逆集合内（XOR/ADD/SUB/ROTATE/PERMUTE）",
                   f"TARGET 由比较点 {compare.id} 提取（{len(target)} 字节）",
                   "未知密钥仅为 8-bit XOR 时使用 256 次爆破；其余常量按静态提取值代入",
                   "字符可打印过滤仅作启发式"]
    warnings = ["仅对简单可逆情形生成；若链不完整或存在未解析步骤，结果不可靠",
                "若输入长度/数据单元与假设不符，请先调整逆运算代码"]
    draft = Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=[], confidence="medium")
    return make_skeleton("code_solve", chain, "solve", draft, warnings=chain.limitations)
