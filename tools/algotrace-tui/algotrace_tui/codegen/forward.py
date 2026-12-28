"""Forward Python code-skeleton generation (text only; never executed)."""

from __future__ import annotations

from typing import Any

from ..core.model import CodeSkeleton, ConstantTable, TransformChain, TransformStep
from .common import (
    Draft, attach_notes, bytes_expr, hexaddr, key_items_expr, load_template, loop_text,
    make_skeleton, render, step_algorithm, step_conf, step_meta, step_tables, step_title,
    table_by_id,
)

_NOTE_PAD = "padding 策略（PKCS#7 / 零填充 / 无填充）需按反汇编确认"


def _title(step: TransformStep, chain: TransformChain, direction: str) -> str:
    label = {"forward": "正变换骨架", "inverse": "逆运算骨架"}.get(direction, direction)
    return f"algotrace-tui · {label} · {step.kind} @ 0x{step.address:x}"


def _base_ctx(step: TransformStep, chain: TransformChain, direction: str, order: int, total: int, func_name: str) -> dict[str, Any]:
    return {
        "TITLE": _title(step, chain, direction),
        "CHAIN_ID": chain.id,
        "ORDER": order,
        "TOTAL": total,
        "CONFIDENCE": step.confidence,
        "ADDRESS": hexaddr(step.address),
        "LOOP_INFO": loop_text(step.loop_info),
        "FUNC_NAME": func_name,
    }


def _todo(step: TransformStep, chain: TransformChain, direction: str, func_name: str, order: int, total: int, reason: str) -> Draft:
    title = _title(step, chain, direction)
    if step.kind == "unknown":
        reason_text = step.notes or "未解析步骤"
        code = (
            f"# {title}\n# {reason_text}\n\n"
            f"def {func_name}(data: bytes) -> bytes:\n"
            f"    # TODO: 未解析步骤 @ 0x{step.address:x}：{reason_text}\n"
            f"    # 该步骤可能为外部函数、运行时生成代码、混淆/VM 或未建模的堆/指针别名\n"
            f"    raise NotImplementedError(\"未解析步骤需按反汇编人工补全\")\n"
        )
        return Draft(code=code, assumptions=["该位置存在未解析步骤，无法静态生成对应 Python 实现"],
                     warnings=["存在未解析步骤，链可能不完整", reason_text], placeholders=[], confidence="low")
    code = (
        f"# {title}\n# {reason}\n\n"
        f"def {func_name}(data: bytes) -> bytes:\n"
        f"    # TODO: {reason}\n    raise NotImplementedError(\"该步骤仅做结构识别，需按反汇编补全\")\n"
    )
    return Draft(code=code, assumptions=["该步骤仅完成结构识别，代码骨架需人工补全"],
                 warnings=[reason, "生成的代码仅为骨架，未执行"], placeholders=[], confidence="low")


def _xor_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    key_imm = meta.get("key_imm")
    key_bytes_hex = meta.get("key_bytes")
    key_value = bytes.fromhex(key_bytes_hex) if isinstance(key_bytes_hex, str) and key_bytes_hex else None
    unit = int(meta.get("unit") or 1)
    runtime_key = bool(meta.get("runtime_key")) or key_value is None
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    assumptions: list[str] = []
    warnings: list[str] = []
    placeholders: list[str] = []
    if runtime_key:
        key_period = int(meta.get("key_period") or 16)
        ctx.update({"KEY_HEX": "{KEY}", "KEY_COMMENT": "  # {KEY} 占位：填入提取到的字节密钥", "KEY_PERIOD": key_period})
        template = load_template("xor_multi.py.tmpl", templates_dir)
        code = render(template, ctx)
        placeholders.append("{KEY}")
        assumptions = ["KEY 为运行时生成的密钥流；填入动态 dump/推导结果后替换占位符", "按字节逐位 XOR，长度与 data 相同"]
        warnings = ["密钥未从静态常量提取，需动态 dump 或人工推导", "未验证是否存在第二轮变换"]
        return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=placeholders, confidence="low")
    if key_value is not None and len(key_value) == 1 and unit == 1:
        ctx.update({"KEY_LITERAL": f"0x{key_value[0]:02x}"})
        template = load_template("xor_single.py.tmpl", templates_dir)
        code = render(template, ctx)
        assumptions = ["data 为逐字节 XOR 的输入（比较点之前的变换缓冲区）", "XOR 为单字节立即数，循环逐字节处理"]
        warnings = ["未验证是否存在第二轮变换", "若实际数据单元宽度不是 1 字节，请改用对应宽度版本"]
        confidence = step.confidence
        return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=[], confidence=confidence)
    if key_value is not None and (len(key_value) > 1 or unit > 1):
        period = len(key_value) if len(key_value) > 1 else 1
        ctx.update({"KEY_HEX": key_value.hex(), "KEY_COMMENT": "  # 从二进制提取的 XOR 密钥/重复周期", "KEY_PERIOD": period})
        if len(key_value) > 1:
            template = load_template("xor_multi.py.tmpl", templates_dir)
            code = render(template, ctx)
            assumptions = [f"KEY 为 {period} 字节重复密钥（key[i % {period}]）", "data 为逐字节 XOR 输入"]
            warnings = ["密钥周期按表长度推断，请确认循环偏移/起点", "未验证是否存在第二轮变换"]
        else:
            code = _xor_word_code(func_name, int.from_bytes(key_value, "little"), unit, direction)
            assumptions = [f"数据按 {unit} 字节小端字处理，XOR 常量来自立即数"]
            warnings = ["循环按字/双字进行 XOR，请确认字节序与数据单元"]
        return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=[], confidence=step.confidence)
    return _todo(step, chain, direction, func_name, order, total, "XOR 密钥/数据单元无法静态确定")


def _xor_word_code(func_name: str, key: int, unit: int, direction: str) -> str:
    bits = 8 * unit
    mask = (1 << bits) - 1
    return (
        f"# 按 {unit} 字节小端字进行 XOR（XOR 自逆，正向/逆向相同）\n\n"
        f"KEY = 0x{key & mask:x}\nMASK = 0x{mask:x}\nUNIT = {unit}\n\n"
        f"def {func_name}(data: bytes) -> bytes:\n"
        f"    out = bytearray(data)\n"
        f"    for off in range(0, len(out) - UNIT + 1, UNIT):\n"
        f"        value = int.from_bytes(out[off:off + UNIT], 'little') ^ KEY\n"
        f"        out[off:off + UNIT] = (value & MASK).to_bytes(UNIT, 'little')\n"
        f"    return bytes(out)\n"
    )


def _tea_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    algorithm = closure_algorithm(step, meta)
    rounds = meta.get("rounds")
    rounds_assumed = bool(meta.get("rounds_assumed"))
    direction_binary = meta.get("direction", "encrypt")
    effective = direction
    if direction_binary == "decrypt":
        effective = "inverse" if direction == "forward" else "forward"
    template_name = f"{algorithm.lower()}_{'forward' if effective == 'forward' else 'inverse'}.py.tmpl"
    if algorithm == "XXTEA":
        return _xxtea_draft(step, chain, direction, func_name, order, total)
    if rounds is None:
        rounds = 32
    key_bytes = bytes.fromhex(meta["key_bytes"]) if meta.get("key_bytes") else None
    key_items, key_comment, placeholders = key_items_expr(key_bytes[:16] if key_bytes else None)
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    ctx.update({
        "ROUNDS": rounds, "DELTA": f"0x{int(meta.get('delta', 0x9E3779B9)):08X}",
        "KEY_ITEMS": key_items, "KEY_COMMENT": key_comment,
    })
    template = load_template(template_name, templates_dir)
    code = render(template, ctx)
    assumptions = [
        f"{algorithm} 按 {rounds} 轮、delta=0x9E3779B9 生成；输入为两个 32-bit 字（小端）",
        "每轮加法按 32-bit 截断（& 0xFFFFFFFF）",
        f"密钥为 4×32-bit 小端字；来源：{meta.get('key_source') or '未提取'}",
    ]
    warnings: list[str] = []
    if rounds_assumed:
        warnings.append("未定位到轮循环，轮数按标准 32 轮推测，请确认")
    if rounds != 32:
        warnings.append(f"检测到非标准轮数 {rounds}（魔改/轮数变体），请核对")
    if meta.get("delta_negated"):
        warnings.append("delta 以负值/减法形式出现，骨架仍使用 +0x9E3779B9，请核对轮函数")
    if key_bytes is None:
        warnings.append("密钥未提取，KEY 保留 {KEY} 占位")
    if meta.get("direction") == "decrypt":
        warnings.append("目标函数名/结构提示为解密方向；请确认正/逆骨架方向")
    warnings.append("TEA 系骨架基于结构指纹，轮函数异或/加法顺序需按反汇编核对")
    placeholders.extend([p for p in ("{KEY}",) if p in key_comment or key_bytes is None and p not in placeholders])
    confidence = step.confidence
    return Draft(code=code, assumptions=assumptions, warnings=warnings,
                 placeholders=list(dict.fromkeys(placeholders)), confidence=confidence)


def closure_algorithm(step: TransformStep, meta: dict[str, Any]) -> str:
    alg = getattr(step, "_algorithm", None) or meta.get("algorithm") or ""
    return str(alg)


def _xxtea_draft(step, chain, direction, func_name, order, total) -> Draft:
    meta = step_meta(step)
    key_bytes = bytes.fromhex(meta["key_bytes"]) if meta.get("key_bytes") else None
    key_items, key_comment, placeholders = key_items_expr(key_bytes[:16] if key_bytes else None)
    if direction == "forward":
        body = (
            "def __FUNC__(v: list[int], key: list[int]) -> list[int]:\n"
            "    n = len(v)\n"
            "    if n < 2:\n        return v\n"
            "    delta = 0x9E3779B9\n"
            "    rounds = 6 + 52 // n\n"
            "    total = 0\n"
            "    z = v[-1]\n"
            "    while rounds > 0:\n"
            "        total = (total + delta) & 0xFFFFFFFF\n"
            "        e = (total >> 2) & 3\n"
            "        for p in range(n - 1):\n"
            "            y = v[p + 1]\n"
            "            mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z))\n"
            "            v[p] = (v[p] + mx) & 0xFFFFFFFF\n"
            "            z = v[p]\n"
            "        y = v[0]\n"
            "        mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (key[((n - 1) & 3) ^ e] ^ z))\n"
            "        v[-1] = (v[-1] + mx) & 0xFFFFFFFF\n"
            "        z = v[-1]\n"
            "        rounds -= 1\n"
            "    return v\n"
        )
    else:
        body = (
            "def __FUNC__(v: list[int], key: list[int]) -> list[int]:\n"
            "    n = len(v)\n"
            "    if n < 2:\n        return v\n"
            "    delta = 0x9E3779B9\n"
            "    rounds = 6 + 52 // n\n"
            "    total = (rounds * delta) & 0xFFFFFFFF\n"
            "    y = v[0]\n"
            "    while total != 0:\n"
            "        e = (total >> 2) & 3\n"
            "        for p in range(n - 1, 0, -1):\n"
            "            z = v[p - 1]\n"
            "            mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z))\n"
            "            v[p] = (v[p] - mx) & 0xFFFFFFFF\n"
            "            y = v[p]\n"
            "        z = v[-1]\n"
            "        mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (key[0 ^ e] ^ z))\n"
            "        v[0] = (v[0] - mx) & 0xFFFFFFFF\n"
            "        y = v[0]\n"
            "        total = (total - delta) & 0xFFFFFFFF\n"
            "    return v\n"
        )
    body = body.replace("__FUNC__", func_name)
    code = (
        f"# {_title(step, chain, direction)}\n"
        f"# XXTEA：轮数 = 6 + 52/n（n 为 32-bit 字数），delta = 0x9E3779B9\n\n"
        f"KEY = [{key_items}]{key_comment}\n\n" + body
    )
    return Draft(code=code,
                 assumptions=["v 为按小端拆分的 32-bit 字列表，n = len(v)", "XXTEA 轮数固定公式 6 + 52 // n"],
                 warnings=["XXTEA 的 n 与字节序需按反汇编确认；骨架按常见小端版本生成", "密钥未提取时保留 {KEY} 占位"] if key_bytes is None else ["XXTEA 的 n 与字节序需按反汇编确认；骨架按常见小端版本生成"],
                 placeholders=placeholders, confidence=step.confidence)


def _base64_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    binary_direction = meta.get("direction", "encode")
    encode = binary_direction == "encode"
    if direction == "inverse":
        encode = not encode
    table = table_by_id(tables, meta.get("table_id") or (step_tables(step) or [None])[0])
    if table is not None:
        try:
            custom_table = table.values.decode("latin-1")
        except Exception:
            custom_table = "{CUSTOM_TABLE}"
    else:
        custom_table = "{CUSTOM_TABLE}"
    diff_note = meta.get("diff") or ("与标准表一致" if table else "表未提取")
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    ctx.update({"CUSTOM_TABLE": custom_table, "DIFF_NOTE": diff_note})
    template = load_template("base64_encode.py.tmpl" if encode else "base64_decode.py.tmpl", templates_dir)
    code = render(template, ctx)
    placeholders = [] if table else ["{CUSTOM_TABLE}"]
    assumptions = [
        f"字母表为 64 字节自定义表（{table.id if table else '未提取'}），差异：{diff_note}",
        "编码方向：" + ("encode（3→4）" if encode else "decode（4→3）"),
        "按标准 Base64 位分组；padding 策略需与目标一致",
    ]
    warnings = [f"Base64 魔改/自定义表：{diff_note}" if table and table.diff_from_standard else "Base64 表为标准表；仍请确认是否存在后处理/padding 差异",
                "若目标使用自定义 padding/无 padding 或额外字节处理，需调整 base64.b64encode/b64decode 调用"]
    if table is None:
        warnings.append("未定位到字母表，CUSTOM_TABLE 保留 {CUSTOM_TABLE} 占位")
    return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=placeholders, confidence=step.confidence)


def _aes_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    mode = meta.get("mode") or ("CBC" if chain.detected_algorithm == "AES_CBC" else "ECB")
    mode = str(mode).upper()
    binary_direction = meta.get("direction", "encrypt")
    operation = binary_direction if direction == "forward" else ("decrypt" if binary_direction == "encrypt" else "encrypt")
    template_name = "aes_forward.py.tmpl" if operation == "encrypt" else "aes_inverse.py.tmpl"
    sbox = table_by_id(tables, meta.get("sbox_table_id")) or next((t for t in tables.values() if (t.matched_algorithm or "").startswith("aes_sbox")), None)
    if sbox is None:
        sbox_hex = "{SBOX}"
        placeholders = ["{SBOX}"]
    else:
        sbox_hex = sbox.values.hex()
        placeholders = []
    key_bytes = bytes.fromhex(meta["key_bytes"]) if meta.get("key_bytes") else None
    if key_bytes:
        key_hex = key_bytes.hex()
        key_comment = f"  # 从二进制提取的 {len(key_bytes) * 8}-bit 密钥"
    else:
        key_hex = "{KEY}"
        key_comment = "  # {KEY} 占位：填入提取到的 AES 密钥"
        placeholders.append("{KEY}")
    if mode == "CBC":
        if meta.get("iv_bytes"):
            iv_hex = meta["iv_bytes"]
            iv_comment = "  # 从二进制提取的 16 字节 IV"
        else:
            iv_hex = "{IV}"
            iv_comment = "  # {IV} 占位：填入 16 字节 IV"
            placeholders.append("{IV}")
        mode_init = "modes.CBC(IV)"
    else:
        iv_hex = "00" * 16
        iv_comment = "  # ECB 模式不使用 IV"
        mode_init = "modes.ECB()"
    rounds = int(meta.get("rounds") or 10)
    key_bits = int(meta.get("key_bits") or (len(key_bytes) * 8 if key_bytes else 128))
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    ctx.update({
        "ALGORITHM": f"AES-{mode}", "DIRECTION": operation, "ROUNDS": rounds, "KEY_BITS": key_bits,
        "SBOX_ID": sbox.id if sbox else "{SBOX}", "SBOX_HEX": sbox_hex, "KEY_HEX": key_hex,
        "KEY_COMMENT": key_comment, "IV_HEX": iv_hex, "IV_COMMENT": iv_comment, "MODE_INIT": mode_init,
    })
    template = load_template(template_name, templates_dir)
    code = render(template, ctx)
    assumptions = [
        f"AES-{mode} {operation}，轮数按 {rounds} 生成；填充按 PKCS#7",
        "代码使用 cryptography 的 AES 原语；若目标为纯位运算/魔改轮函数，请按 SBOX 与反汇编展开",
        "密钥/IV 从静态常量或调用参数提取；若来自栈上临时数组或运行时派生，需手工替换",
    ]
    warnings = ["AES 指纹为 S-box/模式/结构识别，不能保证轮函数与目标逐位一致", _NOTE_PAD]
    if meta.get("modified_sbox"):
        warnings.append("检测到魔改 S-box：标准 cryptography AES 不会匹配目标，必须使用提取的 SBOX 手工展开 SubBytes/逆变换")
    std_rounds = {128: 10, 192: 12, 256: 14}.get(key_bits, 10)
    if rounds != std_rounds:
        warnings.append(f"检测到轮数 {rounds} ≠ 标准 {std_rounds}；标准库骨架不适用，需按反汇编展开")
    if not key_bytes:
        warnings.append("密钥未提取，KEY 保留 {KEY} 占位")
    if mode == "CBC" and not meta.get("iv_bytes"):
        warnings.append("IV 未提取，IV 保留 {IV} 占位")
    if meta.get("rounds_assumed"):
        warnings.append(f"未定位到轮循环，按 {rounds} 轮推测")
    if operation == "decrypt":
        warnings.append("解密骨架假设 PKCS#7 padding；如目标为自定义 padding 请调整")
    return Draft(code=code, assumptions=assumptions, warnings=warnings,
                 placeholders=list(dict.fromkeys(placeholders)), confidence=step.confidence)


def _hash_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    algorithm = getattr(step, "_algorithm", None) or meta.get("algorithm") or "HASH"
    algorithm = str(algorithm).upper()
    if algorithm == "CRC32":
        return_type = "int"
        body = "    import zlib\n    return zlib.crc32(data) & 0xFFFFFFFF"
        note = "zlib.crc32 为 IEEE 多项式参考；目标可能自定义初值/异或输出"
    elif algorithm == "MD5":
        return_type = "bytes"
        body = "    import hashlib\n    return hashlib.md5(data).digest()"
        note = "hashlib.md5 仅作标准实现参考；目标 IV/轮数可能魔改"
    elif algorithm in {"SHA1", "SHA-1"}:
        return_type = "bytes"
        body = "    import hashlib\n    return hashlib.sha1(data).digest()"
        note = "hashlib.sha1 仅作标准实现参考"
    elif algorithm in {"SHA256", "SHA-256"}:
        return_type = "bytes"
        body = "    import hashlib\n    return hashlib.sha256(data).digest()"
        note = "hashlib.sha256 仅作标准实现参考"
    else:
        return_type = "bytes"
        body = f"    # TODO: {algorithm} 哈希/校验实现需按反汇编补全\n    raise NotImplementedError(\"{algorithm} 骨架待补全\")"
        note = "未识别的哈希结构"
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    ctx.update({"ALGORITHM": algorithm, "RETURN_TYPE": return_type, "BODY": body, "NOTE": note})
    code = render(load_template("hash_forward.py.tmpl", templates_dir), ctx)
    assumptions = [f"目标使用标准 {algorithm}（表/常量指纹匹配）", "哈希/校验为不可逆步骤；无法生成逆运算骨架"]
    warnings = ["不可逆，需字典/爆破/碰撞；本工具不自动求解", note,
                "不可逆步骤不生成 inverse 骨架；若目标为自定义变体，请按提取的常量表核对"]
    return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=[], confidence=step.confidence)


def _feistel_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    rounds = meta.get("rounds")
    places: list[str] = []
    if rounds is None:
        rounds = 16
        places.append("{ROUNDS}")
    f_name = meta.get("f_function") or "{F_FUNCTION}"
    if f_name == "{F_FUNCTION}":
        places.append("{F_FUNCTION}")
    f_hint = f"{meta.get('f_function')} @ 0x{meta.get('f_address'):x}" if meta.get("f_function") and meta.get("f_address") else "未直接看到 F 调用，可能已内联"
    # Round keys from an extracted table when possible.
    key_values: list[int] = []
    for tid in meta.get("table_ids", []) or []:
        table = table_by_id(tables, tid)
        if table and len(table.values) >= 4 and len(table.values) % 4 == 0:
            key_values = [int.from_bytes(table.values[i:i + 4], "little") for i in range(0, min(len(table.values), 64), 4)]
            break
    if key_values:
        key_expr = "[" + ", ".join(f"0x{v:08x}" for v in key_values) + "]"
    else:
        key_expr = "[None] * ROUNDS"
        places.append("{ROUND_KEYS}")
    places.append("{F_FUNCTION}") if "{F_FUNCTION}" in f_name and "{F_FUNCTION}" not in places else None
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    ctx.update({"ROUNDS": rounds, "F_FUNCTION": f_name, "F_HINT": f_hint, "ROUND_KEYS": key_expr})
    template = load_template("feistel_forward.py.tmpl" if direction == "forward" else "feistel_inverse.py.tmpl", templates_dir)
    code = render(template, ctx)
    # Template has a fixed placeholder for round keys; replace the literal
    # line if extracted round keys are available.
    code = code.replace("ROUND_KEYS = [None] * ROUNDS  # {ROUND_KEYS} 占位：填入每轮子密钥",
                        f"ROUND_KEYS = {key_expr}" + ("" if key_values else "  # {ROUND_KEYS} 占位：填入每轮子密钥"))
    for token in ("{ROUNDS}", "{ROUND_KEYS}", "{F_FUNCTION}"):
        if token in code and token not in places:
            places.append(token)
    assumptions = [
        f"Feistel 结构：{rounds} 轮；每轮 (L, R) -> (R, L XOR F(R, round_key))",
        "F 函数与轮密钥顺序必须按反汇编补全；骨架以两组等宽 32-bit 半块为示例",
        "轮密钥/表可能来自常量表或运行时派生",
    ]
    warnings = ["Feistel 为结构指纹识别，不保证 F 函数/轮密钥顺序与目标一致",
                "未验证两半交换方向/最后一轮是否交换；请按反汇编调整"]
    if not meta.get("f_function"):
        warnings.append("未直接看到轮内 F 调用（可能已内联），F 函数保留 {F_FUNCTION} 占位")
    if rounds == 16 and meta.get("rounds") is None:
        warnings.append("循环次数未能静态确定，ROUNDS 暂按 16 占位")
    if not key_values:
        warnings.append("轮密钥未从常量表提取，ROUND_KEYS 保留 {ROUND_KEYS} 占位")
    return Draft(code=code, assumptions=assumptions, warnings=warnings,
                 placeholders=list(dict.fromkeys(places)), confidence=step.confidence)


def _sbox_draft(step, chain, tables, direction, func_name, order, total) -> Draft:
    meta = step_meta(step)
    table = table_by_id(tables, meta.get("table_id") or (step_tables(step) or [None])[0])
    places: list[str] = []
    if table is not None:
        hex_value = table.values.hex()
        table_comment = f"  # {table.id} · {table.kind} · 匹配={table.matched_algorithm or 'custom'} · {len(table.values)} 字节"
    else:
        hex_value = "{SBOX}"
        table_comment = "  # {SBOX} 占位"
        places.append("{SBOX}")
    title = _title(step, chain, direction)
    if direction == "forward":
        code = (
            f"# {title}\n# {step.operation}\n\n"
            f"SBOX = bytes.fromhex(\"{hex_value}\"){table_comment}\n\n"
            f"def {func_name}(data: bytes) -> bytes:\n"
            f"    return bytes(SBOX[b] for b in data)\n"
        )
        assumptions = [f"buf[i] = table[buf[i]]，表大小 {table.size if table else '?'} 字节", "表按字节索引，输入每个字节范围 0..255"]
        warnings = ["S-box 逆表通过枚举原表构造；非双射表无法唯一求逆"]
    else:
        code = (
            f"# {title}\n# {step.operation} 的逆运算\n\n"
            f"SBOX = bytes.fromhex(\"{hex_value}\"){table_comment}\n\n"
            f"def _inverse_table(table: bytes) -> dict[int, int]:\n"
            f"    inv = {{}}\n"
            f"    for i, v in enumerate(table):\n"
            f"        if v in inv:\n"
            f"            raise ValueError(\"S-box 不是双射，无法唯一求逆；请人工分析\")\n"
            f"        inv[v] = i\n"
            f"    return inv\n\n"
            f"def {func_name}(data: bytes) -> bytes:\n"
            f"    inv = _inverse_table(SBOX)\n"
            f"    return bytes(inv[b] for b in data)\n"
        )
        assumptions = ["逆表由原表枚举生成：inv[SBOX[i]] = i", "要求 S-box 为双射"]
        warnings = ["非双射/非满射 S-box 无法唯一求逆，代码会显式报错", "若目标按块/多表切换，需按反汇编调整"]
    if table is not None and table.diff_from_standard:
        warnings.append(f"表为魔改变体：{table.diff_from_standard}")
    return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=places, confidence=step.confidence)


def _permute_draft(step, chain, tables, direction, func_name, order, total) -> Draft:
    meta = step_meta(step)
    table = table_by_id(tables, meta.get("table_id") or (step_tables(step) or [None])[0])
    places: list[str] = []
    if table is not None:
        values = list(table.values)
        if values and min(values) == 1 and sorted(values) == list(range(1, len(values) + 1)):
            values = [v - 1 for v in values]
        perm_expr = "[" + ", ".join(str(v) for v in values) + "]"
        table_comment = f"  # {table.id} · {len(values)} 字节置换表"
        size = len(values)
    else:
        perm_expr = "[0, 1, 2, 3]"
        table_comment = "  # {PERM} 占位：填入置换表"
        size = 0
        places.append("{PERM}")
    title = _title(step, chain, direction)
    transform_expr = "PERM[i]" if direction == "forward" else "INV[i]"
    inv_block = "" if direction == "forward" else (
        "INV = [0] * len(PERM)\nfor _i, _p in enumerate(PERM):\n    INV[_p] = _i\n"
    )
    code = (
        f"# {title}\n# 置换方向需按反汇编确认：骨架按 out[i] = in[PERM[i]]（gather）生成；\n"
        f"# 若实际是 out[PERM[i]] = in[i]（scatter），请对 PERM 取逆或交换正/逆骨架。\n\n"
        f"PERM = {perm_expr}{table_comment}\n"
        f"{inv_block}\n"
        f"def {func_name}(data: bytes) -> bytes:\n"
        f"    if not PERM:\n        return data\n"
        f"    block = len(PERM)\n"
        f"    out = bytearray(data)\n"
        f"    for base in range(0, len(data) - len(data) % block, block):\n"
        f"        for i in range(block):\n"
        f"            out[base + i] = data[base + {transform_expr}]\n"
        f"    return bytes(out)\n"
    )
    assumptions = [
        f"按 {size or '未知'} 字节块做置换，表为 0-based 索引" if size else "置换表未提取，PERM 保留占位",
        "gather 形式：out[i] = in[PERM[i]]；每块独立",
        "块大小按表长度推断",
    ]
    warnings = ["置换方向（gather/scatter）需按反汇编读写顺序确认", "若输入长度不足一整块，尾部按原样保留（骨架假设）"]
    if table is None:
        warnings.append("未定位到置换表，PERM 保留 {PERM} 占位")
    if not (meta.get("valid_permutation", True)):
        warnings.append("表值不是完整置换，逆表可能不唯一")
    return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=places, confidence=step.confidence)


def _arith_code(step, direction, func_name) -> tuple[str, list[str], list[str], list[str]]:
    meta = step_meta(step)
    kind = step.kind
    unit = int(meta.get("unit") or 1)
    key = meta.get("key_imm")
    bits = 8 * unit
    mask = (1 << bits) - 1
    title = f"# {step.operation}（{direction}）\n"
    places: list[str] = []
    assumptions: list[str] = []
    warnings: list[str] = []
    if kind == "swap":
        code = (
            title + "\n"
            f"def {func_name}(data: bytes) -> bytes:\n"
            f"    # TODO: 按反汇编确认交换位置/循环边界；交换是自逆操作\n"
            f"    out = bytearray(data)\n"
            f"    # 示例占位：swap out[i], out[j]；请填入真实索引表达式\n"
            f"    return bytes(out)\n"
        )
        return code, ["交换步骤自逆，逆骨架与正骨架相同"], ["交换位置/索引未从循环完全解析，需人工补全"], places
    if kind in {"add", "sub", "mul"}:
        if key is None:
            key = 0
            places.append("{KEY}")
            key_repr = "{KEY}"
        else:
            key_repr = f"0x{int(key):x}"
        if kind == "add":
            fwd_op, inv_op = "+", "-"
        elif kind == "sub":
            fwd_op, inv_op = "-", "+"
        else:
            fwd_op, inv_op = "*", "mul_inv"
        op = fwd_op if direction == "forward" else inv_op
        if kind == "mul" and direction == "inverse":
            if key is not None and int(key) % 2 == 1:
                code = (
                    title + f"CONST = {key_repr}\nMOD = 1 << {bits}\n"
                    f"INV = pow(CONST, -1, MOD)  # 奇数乘数在模 2^{bits} 下存在逆元\n\n"
                    f"def {func_name}(data: bytes) -> bytes:\n"
                    f"    out = bytearray(data)\n"
                    f"    for off in range(0, len(out) - {unit} + 1, {unit}):\n"
                    f"        v = int.from_bytes(out[off:off + {unit}], 'little')\n"
                    f"        v = (v * INV) % MOD\n"
                    f"        out[off:off + {unit}] = v.to_bytes({unit}, 'little')\n"
                    f"    return bytes(out)\n"
                )
                assumptions = [f"按 {unit} 字节小端字处理", f"乘数 {key_repr} 为奇数，逆元 INV 由 pow(...,-1,MOD) 计算"]
                warnings = ["若实际乘数为偶数，模逆不存在；请核对反汇编"]
            else:
                code = (
                    title + f"CONST = {key_repr}\nMOD = 1 << {bits}\n\n"
                    f"def {func_name}(data: bytes) -> bytes:\n"
                    f"    # TODO: 偶数乘数（或未知乘数）在模 2^{bits} 下不可逆；\n"
                    f"    # 仅能爆破/枚举丢失的因子。确认反汇编后替换此占位。\n"
                    f"    raise NotImplementedError(\"偶数/未知乘数乘法不可唯一求逆\")\n"
                )
                assumptions = [f"按 {unit} 字节小端字处理"]
                warnings = ["乘数为偶数或未知，模 2 的幂不可逆；仅部分可还原"]
        elif kind == "add" and direction == "inverse":
            code = (
                title + f"CONST = {key_repr}\nMASK = 0x{mask:x}\n\n"
                f"def {func_name}(data: bytes) -> bytes:\n"
                f"    out = bytearray(data)\n"
                f"    for off in range(0, len(out) - {unit} + 1, {unit}):\n"
                f"        v = int.from_bytes(out[off:off + {unit}], 'little')\n"
                f"        v = (v - CONST) & MASK\n"
                f"        out[off:off + {unit}] = v.to_bytes({unit}, 'little')\n"
                f"    return bytes(out)\n"
            )
            assumptions = [f"按 {unit} 字节小端字处理；逆运算为减 CONST 并模 2^{bits}"]
            warnings = ["循环次数/数据单元需按反汇编确认"]
        elif kind == "sub" and direction == "inverse":
            code = (
                title + f"CONST = {key_repr}\nMASK = 0x{mask:x}\n\n"
                f"def {func_name}(data: bytes) -> bytes:\n"
                f"    out = bytearray(data)\n"
                f"    for off in range(0, len(out) - {unit} + 1, {unit}):\n"
                f"        v = int.from_bytes(out[off:off + {unit}], 'little')\n"
                f"        v = (v + CONST) & MASK\n"
                f"        out[off:off + {unit}] = v.to_bytes({unit}, 'little')\n"
                f"    return bytes(out)\n"
            )
            assumptions = [f"按 {unit} 字节小端字处理；逆运算为加 CONST 并模 2^{bits}"]
            warnings = ["循环次数/数据单元需按反汇编确认"]
        else:
            code = (
                title + f"CONST = {key_repr}\nMASK = 0x{mask:x}\n\n"
                f"def {func_name}(data: bytes) -> bytes:\n"
                f"    out = bytearray(data)\n"
                f"    for off in range(0, len(out) - {unit} + 1, {unit}):\n"
                f"        v = int.from_bytes(out[off:off + {unit}], 'little')\n"
                f"        v = (v {op} CONST) & MASK\n"
                f"        out[off:off + {unit}] = v.to_bytes({unit}, 'little')\n"
                f"    return bytes(out)\n"
            )
            assumptions = [f"按 {unit} 字节小端字处理，模 2^{bits} 截断"]
            warnings = ["循环次数/数据单元需按反汇编确认"]
        return code, assumptions, warnings, places
    if kind in {"shift", "rotate"}:
        direction_op = meta.get("direction", "rol" if kind == "rotate" else "shl")
        amount = meta.get("key_imm")
        if amount is None:
            amount = 0
            places.append("{AMOUNT}")
            amount_repr = "{AMOUNT}"
        else:
            amount_repr = str(int(amount))
        is_rotate = kind == "rotate"
        if direction == "inverse":
            if is_rotate:
                flip = {"rol": "ror", "ror": "rol", "rcl": "rcr", "rcr": "rcl", "rorx": "rol", "rori": "rol"}.get(direction_op, "ror")
                op = flip
            else:
                op = {"shl": "shr", "sal": "shr", "shr": "shl", "sar": "shl", "lsl": "lsr", "lsr": "lsl", "sll": "srl", "srl": "sll"}.get(direction_op, "shr")
        else:
            op = direction_op
        shift_left = {"shl", "sal", "lsl", "sll"}
        shift_right = {"shr", "sar", "lsr", "srl", "sra"}
        if is_rotate:
            flip = {"rol": "ror", "ror": "rol", "rcl": "rcr", "rcr": "rcl", "rorx": "rol", "rori": "rol"}.get(direction_op, "rol")
            rotate_op = direction_op if direction == "forward" else flip
            if rotate_op == "ror":
                expr = "((v >> AMOUNT) | (v << (BITS - AMOUNT))) & MASK"
            else:
                expr = "((v << AMOUNT) | (v >> (BITS - AMOUNT))) & MASK"
            code = (
                title + f"AMOUNT = {amount_repr}\nUNIT = {unit}\nBITS = {bits}\nMASK = 0x{mask:x}\n\n"
                f"def {func_name}(data: bytes) -> bytes:\n"
                f"    out = bytearray(data)\n"
                f"    for off in range(0, len(out) - UNIT + 1, UNIT):\n"
                f"        v = int.from_bytes(out[off:off + UNIT], 'little') & MASK\n"
                f"        v = {expr}\n"
                f"        out[off:off + UNIT] = v.to_bytes(UNIT, 'little')\n"
                f"    return bytes(out)\n"
            )
            assumptions = [f"按 {unit} 字节小端字循环移位，移位量 {amount_repr}", "循环移位为可逆操作，逆运算反向移动相同位数"]
            warnings = ["循环移位方向/宽度需按反汇编确认"]
        else:
            if direction == "forward":
                op = direction_op
            else:
                flip = {"shl": "shr", "sal": "shr", "shr": "shl", "sar": "shl", "lsl": "lsr", "lsr": "lsl", "sll": "srl", "srl": "sll", "sra": "srl", "srl": "sra"}
                op = flip.get(direction_op, "shr")
            py_op = "<<" if op in shift_left else ">>"
            expr = f"(v {py_op} AMOUNT) & MASK"
            code = (
                title + f"AMOUNT = {amount_repr}\nUNIT = {unit}\nMASK = 0x{mask:x}\n\n"
                f"def {func_name}(data: bytes) -> bytes:\n"
                f"    out = bytearray(data)\n"
                f"    for off in range(0, len(out) - UNIT + 1, UNIT):\n"
                f"        v = int.from_bytes(out[off:off + UNIT], 'little')\n"
                f"        v = {expr}\n"
                f"        out[off:off + UNIT] = v.to_bytes(UNIT, 'little')\n"
                f"    return bytes(out)\n"
            )
            assumptions = [f"按 {unit} 字节小端字移位，移位量 {amount_repr}"]
            warnings = ["普通移位会丢失位：逆运算仅还原移位后的值，丢失位需额外信息", "循环次数/方向需按反汇编确认"]
        return code, assumptions, warnings, places
    return _todo(step, None, direction, func_name, 0, 0, "未支持的算术步骤类型")  # pragma: no cover


def _arith_draft(step, chain, tables, direction, func_name, order, total) -> Draft:
    code, assumptions, warnings, places = _arith_code(step, direction, func_name)
    code = f"# {_title(step, chain, direction)}\n# {step.operation}\n\n" + code if not code.startswith("#") else code
    if step.notes:
        warnings = warnings + [step.notes]
    return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=places, confidence=step.confidence)


def _sm4_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    sbox = table_by_id(tables, meta.get("sbox_table_id"))
    sbox_hex = sbox.values.hex() if sbox else "{SBOX}"
    key_bytes = bytes.fromhex(meta["key_bytes"]) if meta.get("key_bytes") else None
    key_hex = key_bytes.hex() if key_bytes else "{KEY}"
    iv_bytes = bytes.fromhex(meta["iv_bytes"]) if meta.get("iv_bytes") else None
    mode = meta.get("mode", "ECB")
    places: list[str] = []
    if not sbox:
        places.append("{SBOX}")
    if not key_bytes:
        places.append("{KEY}")
    if mode == "CBC" and not iv_bytes:
        places.append("{IV}")
    code = (
        f"# {_title(step, chain, direction)}\n"
        f"# SM4-{mode} 结构指纹；以下为常量与轮函数占位骨架（需要手工展开 32 轮）\n\n"
        f"SBOX = bytes.fromhex(\"{sbox_hex}\")\n"
        f"KEY = bytes.fromhex(\"{key_hex}\")\n"
        f"IV = bytes.fromhex(\"{(iv_bytes or b'00' * 16).hex() if mode == 'CBC' else '00' * 16}\")\n"
        f"ROUNDS = {int(meta.get('rounds') or 32)}\n\n"
        f"def {func_name}(data: bytes) -> bytes:\n"
        f"    # TODO: 按反汇编实现 SM4 {'CBC' if mode == 'CBC' else 'ECB'} {direction}（SBOX + L 变换 + FK/CK 轮密钥）\n"
        f"    raise NotImplementedError(\"SM4 骨架仅完成结构/常量提取，轮函数需人工补全\")\n"
    )
    return Draft(code=code, assumptions=["SM4 32 轮 unbalanced Feistel + 字节 S-box + 线性 L 变换", "密钥/IV 为静态提取值或占位"],
                 warnings=["SM4 骨架仅做结构识别，轮函数需按反汇编补全", "S-box 若为魔改变体请核对"],
                 placeholders=places, confidence=step.confidence)


def _des_draft(step, chain, tables, direction, func_name, order, total) -> Draft:
    meta = step_meta(step)
    places = ["{KEY}"]
    code = (
        f"# {_title(step, chain, direction)}\n"
        f"# DES 16 轮 Feistel（IP/FP/E/P 置换表指纹）；骨架仅保留结构与占位\n\n"
        f"KEY = bytes.fromhex(\"{{KEY}}\")  # {{KEY}} 占位：填入 8 字节 DES 密钥\n"
        f"ROUNDS = {int(meta.get('rounds') or 16)}\n\n"
        f"def {func_name}(block: bytes) -> bytes:\n"
        f"    # TODO: 按反汇编实现 IP / 16 轮 Feistel / FP，或使用 cryptography 的 TripleDES/DES 原语\n"
        f"    raise NotImplementedError(\"DES 结构骨架需人工补全\")\n"
    )
    return Draft(code=code, assumptions=["DES 16 轮 Feistel，IP/FP/E/P 表已识别"], warnings=["DES 骨架仅结构识别，S-box/密钥编排需人工补全"],
                 placeholders=places, confidence=step.confidence)


def build_step(
    step: TransformStep,
    chain: TransformChain,
    tables: dict[str, ConstantTable],
    func_name: str,
    direction: str,
    order: int,
    total: int,
    templates_dir: str | None,
) -> Draft:
    """Build code for one step with the requested Python function name."""
    meta = step_meta(step)
    algo = str(getattr(step, "_algorithm", None) or meta.get("algorithm") or "")
    owner_algo = str(getattr(step, "_owner_algorithm", None) or "")
    if step.kind == "unknown":
        return _todo(step, chain, direction, func_name, order, total, step.operation)
    if algo == "XXTEA" or owner_algo == "XXTEA":
        return _xxtea_draft(step, chain, direction, func_name, order, total)
    if algo in {"TEA", "XTEA"} or owner_algo in {"TEA", "XTEA"}:
        return _tea_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if algo in {"AES_CBC", "AES_ECB"} or owner_algo in {"AES_CBC", "AES_ECB"}:
        return _aes_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if algo == "RC4" or owner_algo == "RC4":
        return _rc4_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if algo in {"MD5", "SHA1", "SHA256", "CRC32"} or step.kind == "hash":
        return _hash_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if algo == "Feistel" or (step.kind == "feistel_round" and owner_algo == "Feistel"):
        return _feistel_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if algo == "base64" or step.kind == "encode":
        return _base64_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if step.kind == "xor":
        return _xor_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if step.kind == "sbox":
        return _sbox_draft(step, chain, tables, direction, func_name, order, total)
    if step.kind == "permute":
        return _permute_draft(step, chain, tables, direction, func_name, order, total)
    if algo == "SM4":
        return _sm4_draft(step, chain, tables, direction, func_name, order, total, templates_dir)
    if algo == "DES":
        return _des_draft(step, chain, tables, direction, func_name, order, total)
    if step.kind in {"add", "sub", "mul", "shift", "rotate", "swap"}:
        return _arith_draft(step, chain, tables, direction, func_name, order, total)
    if step.kind == "arx" or algo == "ARX":
        return _todo(step, chain, direction, func_name, order, total,
                     "ARX 结构（add/sub + xor + shift/rotate）仅做结构识别，轮函数需按反汇编补全")
    return _todo(step, chain, direction, func_name, order, total, f"未支持的变换类型 kind={step.kind} algo={algo or '-'}")


def _rc4_draft(step, chain, tables, direction, func_name, order, total, templates_dir) -> Draft:
    meta = step_meta(step)
    key_bytes = bytes.fromhex(meta["key_bytes"]) if meta.get("key_bytes") else None
    if key_bytes:
        key_hex = key_bytes.hex()
        key_comment = f"  # 从二进制提取的 {len(key_bytes)} 字节密钥"
        places: list[str] = []
    else:
        key_hex = "{KEY}"
        key_comment = "  # {KEY} 占位：填入提取到的 RC4 密钥"
        places = ["{KEY}"]
    # RC4 phase steps (KSA/PRGA) are normally combined by the function-level
    # algorithm template; if only one phase was recognised, still emit a full
    # RC4 skeleton with a warning.
    ctx = _base_ctx(step, chain, direction, order, total, func_name)
    ctx.update({"KEY_HEX": key_hex, "KEY_COMMENT": key_comment})
    code = render(load_template("rc4.py.tmpl", templates_dir), ctx)
    assumptions = ["RC4 KSA + PRGA；KSA 初始化 S=0..255 并通过 key[i % len(key)] 打乱",
                   "PRGA 逐字节生成密钥流并 XOR；RC4 为对称流密码，逆运算与正运算相同",
                   f"密钥来源：{meta.get('key_source') or '未提取'}"]
    warnings = ["KSA 的 S 盒在运行时生成，未作为静态常量表提取", "密钥长度/key 周期需按反汇编确认；若 key 为运行时生成请替换 {KEY}" if not key_bytes else "密钥长度/key 周期需按反汇编确认"]
    if step.kind == "swap" and meta.get("phase") == "KSA":
        warnings.append("此步骤仅覆盖 KSA；若另一阶段未在同一函数识别，需结合调用链确认 PRGA")
    return Draft(code=code, assumptions=assumptions, warnings=warnings, placeholders=places, confidence=step.confidence)


def generate_forward(
    chain: TransformChain,
    compare: Any,
    tables: list[ConstantTable],
    templates_dir: str | None = None,
    rules: Any = None,
) -> CodeSkeleton:
    table_map = {t.id: t for t in tables}
    total = len(chain.steps)
    assumptions: list[str] = []
    warnings: list[str] = [lim for lim in chain.limitations]
    placeholders: list[str] = []
    if total == 0:
        code = (
            f"# algotrace-tui · 正变换骨架 · {chain.id}\n"
            f"# 输入点 → 比较点之间未识别到变换步骤；可能为直接比较、内联/混淆或分析失效。\n"
            f"# TODO: 结合反汇编补全变换链。\n\n"
            f"def transform(data: bytes) -> bytes:\n"
            f"    # TODO: 尚未识别出变换步骤\n"
            f"    return data\n"
        )
        draft = Draft(code=code, assumptions=["未识别到变换步骤，无法给出具体算法结构"],
                      warnings=["链中无变换步骤，不保证还原目标算法"], placeholders=[], confidence="low")
        return make_skeleton("code_fwd", chain, "forward", draft, assumptions=assumptions, warnings=warnings)
    if total >= 2 and all(str(getattr(s, "_algorithm", "") or "") == "RC4" for s in chain.steps):
        # KSA + PRGA are two traced steps but one RC4 routine; generate one
        # complete routine instead of nesting two full RC4 implementations.
        draft = build_step(chain.steps[0], chain, table_map, "transform", "forward", 1, total, templates_dir)
        draft.warnings.append("链中包含 KSA 与 PRGA 两个跟踪步骤；代码骨架合并为一个完整 RC4 例程")
        return make_skeleton("code_fwd", chain, "forward", draft, assumptions=assumptions, warnings=warnings)
    aes_algs = {str(getattr(s, "_algorithm", "") or "") for s in chain.steps}
    if total >= 2 and len(aes_algs) == 1 and next(iter(aes_algs)) in {"AES_CBC", "AES_ECB"}:
        # Multiple helper-level AES steps (e.g. Cipher + wrapper fragments)
        # all belong to one block-cipher routine; emit one standard skeleton.
        draft = build_step(chain.steps[0], chain, table_map, "transform", "forward", 1, total, templates_dir)
        draft.warnings.append("链中多个 AES 相关步骤合并为一个 AES 骨架；请按反汇编确认各辅助函数职责")
        return make_skeleton("code_fwd", chain, "forward", draft, assumptions=assumptions, warnings=warnings)
    if total == 1:
        draft = build_step(chain.steps[0], chain, table_map, "transform", "forward", 1, 1, templates_dir)
        return make_skeleton("code_fwd", chain, "forward", draft, assumptions=assumptions, warnings=warnings)
    defs: list[str] = []
    calls: list[str] = []
    for idx, step in enumerate(chain.steps, 1):
        name = f"step_{idx}_fwd"
        draft = build_step(step, chain, table_map, name, "forward", idx, total, templates_dir)
        defs.append(draft.code.rstrip())
        calls.append(f"    data = {name}(data)")
        assumptions.extend(draft.assumptions)
        warnings.extend(draft.warnings)
        placeholders.extend(draft.placeholders)
    wrapper = (
        f"# 多步变换链：按识别到的顺序组合 {total} 个步骤\n"
        f"# {chain.id} · detected_algorithm={chain.detected_algorithm or 'multi_stage'}\n\n"
        + "\n\n".join(defs)
        + "\n\ndef transform(data: bytes) -> bytes:\n"
        + ("    # 注意：若某步输出为 str（如 Base64 编码），请按步骤类型调整变量类型\n" if any(s.kind == "encode" for s in chain.steps) else "")
        + "\n".join(calls)
        + "\n    return data\n"
    )
    draft = Draft(code=wrapper, assumptions=assumptions + ["多步链按调用/地址顺序拼接；实际分支路径需人工确认"],
                  warnings=warnings + ["多步链的中间缓冲区类型/长度变化与常量命名冲突需人工检查"],
                  placeholders=list(dict.fromkeys(placeholders)),
                  confidence=min((s.confidence for s in chain.steps), default="low"))
    return make_skeleton("code_fwd", chain, "forward", draft, assumptions=assumptions, warnings=warnings)
