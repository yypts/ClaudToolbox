"""Syntax-only PHP obfuscation helpers for the skeleton generator.

Every function returns data.  No generated function is called and no source
is compiled.  ``base64_eval`` deliberately keeps ``__B64_CODE__`` unfilled.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

OBFUSCATIONS: list[dict[str, str]] = [
    {
        "id": "var_obfuscate",
        "name": "变量名改短（$__a）",
        "description": "把内部变量名改为短变量 $__a；仅改语法，不改变功能。",
    },
    {
        "id": "func_variable",
        "name": "函数变量（$f='__FUNC__'）",
        "description": "先存入变量再动态调用：$f='__FUNC__'; $f(__VAR__);。",
    },
    {
        "id": "string_split",
        "name": "字符串拆分（'sy'.'st'.'em'）",
        "description": "把函数名拆成点号拼接的字符串常量。",
    },
    {
        "id": "char_concat",
        "name": "字符拼接（chr(...)）",
        "description": "把函数名拆成 chr(十进制) 拼接的表达式。",
    },
    {
        "id": "comment_insert",
        "name": "注释插入（/**/）",
        "description": "在调用括号前插入注释；不拆分标识符本身。",
    },
    {
        "id": "whitespace_mix",
        "name": "空白混合（Tab / 换行）",
        "description": "在语句间混入 Tab 与换行，保持语句分隔合法。",
    },
    {
        "id": "case_mix",
        "name": "大小写混合（SyStEm）",
        "description": "交替大小写函数名；PHP 函数名不区分大小写。",
    },
    {
        "id": "backslash_escape",
        "name": "前导反斜杠（\\system）",
        "description": "使用全局命名空间限定形式 \\函数名；保持为合法调用。",
    },
    {
        "id": "concat_assign",
        "name": "分段赋值（$a='sys'; $b='tem'; $c=$a.$b;）",
        "description": "把函数名拆成两个变量再拼接调用。",
    },
    {
        "id": "base64_eval",
        "name": "base64 eval 骨架",
        "description": "输出 <?php eval(base64_decode('__B64_CODE__')); ?>；__B64_CODE__ 保持未替换。",
    },
]
OBFUSCATION_BY_ID = {item["id"]: item for item in OBFUSCATIONS}
OBFUSCATION_IDS = set(OBFUSCATION_BY_ID)
PHP_ONLY_OBFUSCATIONS = set(OBFUSCATION_IDS)


@dataclass(frozen=True)
class CallPlan:
    """Prefix statements and a callable expression for a PHP call skeleton."""

    statements: list[str]
    callee: str
    args: str
    comment: bool = False

    def call_expression(self) -> str:
        marker = "/**/" if self.comment else ""
        argument = self.args if self.args.startswith("$") else f"${self.args}"
        return f"{self.callee}{marker}({argument})"

    def call_statement(self) -> str:
        return self.call_expression() + ";"


def valid_identifier(value: str, fallback: str) -> str:
    return value if value and IDENTIFIER_RE.fullmatch(value) else fallback


def _split_parts(name: str, parts: int) -> list[str]:
    parts = max(1, min(parts, len(name)))
    size = (len(name) + parts - 1) // parts
    result: list[str] = []
    for index in range(0, len(name), size):
        result.append(name[index : index + size])
    return [part for part in result if part] or [name]


def _php_string(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _pick_name(preferred: str, taken: set[str]) -> str:
    if preferred not in taken:
        return preferred
    candidate = "_" + preferred
    while candidate in taken:
        candidate = "_" + candidate
    return candidate


def plan_php_call(func_name: str, var_name: str, obfuscation: list[str]) -> CallPlan:
    """Build prefix statements + a callable for the given function.

    ``base64_eval`` is handled by the PHP builder before this function is
    called; passing it here is harmless and ignored.
    """
    obfs = set(obfuscation)
    raw = func_name

    if "case_mix" in obfs:
        raw = "".join(char.upper() if index % 2 == 0 else char.lower() for index, char in enumerate(raw))
    if "backslash_escape" in obfs and not raw.startswith("\\"):
        raw = "\\" + raw

    statements: list[str] = []
    taken = {var_name}
    complex_callee = False

    if "concat_assign" in obfs:
        halves = _split_parts(raw, 2)
        left = halves[0]
        right = halves[1] if len(halves) > 1 else ""
        first = _pick_name("a", taken)
        taken.add(first)
        second = _pick_name("b", taken)
        taken.add(second)
        target = _pick_name("f" if "func_variable" in obfs else "c", taken)
        statements.append(f"${first}={_php_string(left)};")
        statements.append(f"${second}={_php_string(right)};")
        statements.append(f"${target}=${first}.${second};")
        return CallPlan(
            statements=statements,
            callee=f"${target}",
            args=var_name,
            comment="comment_insert" in obfs,
        )

    if "char_concat" in obfs:
        expr = ".".join(f"chr({ord(char)})" for char in raw)
        complex_callee = True
    elif "string_split" in obfs:
        count = 3 if len(raw) >= 6 else 2
        pieces = _split_parts(raw, count)
        expr = ".".join(_php_string(piece) for piece in pieces)
        complex_callee = True
    else:
        # A plain function name is only valid unquoted; if a leading
        # backslash was requested, keep it so ``\system`` remains callable.
        expr = raw
        complex_callee = False

    if "func_variable" in obfs:
        target = _pick_name("f", taken)
        if complex_callee:
            statements.append(f"${target}={expr};")
        else:
            statements.append(f"${target}={_php_string(expr)};")
        return CallPlan(
            statements=statements,
            callee=f"${target}",
            args=var_name,
            comment="comment_insert" in obfs,
        )

    callee = f"({expr})" if complex_callee else expr
    return CallPlan(
        statements=statements,
        callee=callee,
        args=var_name,
        comment="comment_insert" in obfs,
    )
