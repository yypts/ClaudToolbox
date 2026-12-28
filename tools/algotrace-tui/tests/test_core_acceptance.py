from __future__ import annotations

import hashlib
from pathlib import Path

from algotrace_tui.core.binary_loader import load_binary


def _target_bytes(compare):
    assert compare.target_literal
    return bytes.fromhex(compare.target_literal)


def test_xor_single_byte_chain_skeletons(analyzer, sample):
    result = analyzer.analyze(sample("xor_loop_O0"), force=True)
    assert result.binary.file_type == "elf"
    assert result.input_points and result.input_points[0].kind == "fgets"
    assert result.input_points[0].target_buffer == "rbp-0x50"
    assert result.input_points[0].buffer_size == 64
    compare = result.compare_points[0]
    assert compare.kind == "memcmp"
    assert compare.target_literal == "2b382c2c31782c213f2f2c383e2c377229693f2c3e7b2c3a223731317c3f2a28"
    assert len(_target_bytes(compare)) == 32

    chain = result.chains[0]
    assert chain.detected_algorithm == "xor_single_byte"
    assert chain.is_invertible == "yes"
    assert len(chain.steps) == 1
    step = chain.steps[0]
    assert step.kind == "xor"
    assert "0x5a" in step.operation
    assert step.loop_info["iterations"] == 32
    assert step.loop_info["stride"] == 1
    assert step.loop_info["data_unit"] == 1

    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    sol = result.skeleton(chain.id, "solve")
    assert fwd and inv and sol
    assert "bytes(b ^ 0x5a for b in data)" in fwd.code
    assert "bytes(b ^ 0x5a for b in data)" in inv.code
    assert fwd.assumptions and fwd.warnings and inv.assumptions and inv.warnings
    assert sol.direction == "solve"
    assert "TARGET = bytes.fromhex(" in sol.code
    assert compare.target_literal in sol.code
    assert "for key in range(256)" in sol.code
    assert "def solve()" in sol.code
    assert sol.assumptions and sol.warnings
    assert "未验证是否存在第二轮变换" in fwd.warnings


def test_optimized_pointer_loop_bound_resolved(analyzer, sample):
    result = analyzer.analyze(sample("xor_loop_O1"), force=True)
    chain = result.chains[0]
    step = chain.steps[0]
    assert chain.detected_algorithm == "xor_single_byte"
    assert step.loop_info["iterations"] == 32
    assert step.confidence == "high"


def test_xtea_algorithm_key_rounds_and_skeletons(analyzer, sample):
    result = analyzer.analyze(sample("xtea_O0"), force=True)
    compare = result.compare_points[0]
    assert compare.target_literal == "deadbeef01020304"
    key_tables = [t for t in result.constant_tables if t.kind == "xor_key" and len(t.values) == 16]
    assert key_tables, "expected 4 x 32-bit key constant table"
    assert key_tables[0].values.hex() == "67452301efcdab8998badcfe10325476"
    assert any(t.matched_algorithm == "tea_delta" for t in result.constant_tables)

    chain = result.chains[0]
    assert chain.detected_algorithm == "XTEA"
    assert chain.is_invertible == "yes"
    step = chain.steps[0]
    assert step.loop_info["iterations"] == 32
    assert "XTEA" in step.operation and "32" in step.operation

    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and inv
    assert "XTEA" in fwd.code and "ROUNDS = 32" in fwd.code
    assert "KEY = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210]" in fwd.code
    assert "sum_ = (DELTA * ROUNDS) & 0xFFFFFFFF" in inv.code
    assert "v1 = (v1 -" in inv.code
    assert fwd.placeholders == [] and inv.placeholders == []
    assert fwd.assumptions and fwd.warnings and inv.assumptions and inv.warnings


def test_modified_base64_table_variant(analyzer, sample):
    result = analyzer.analyze(sample("base64_custom_O0"), force=True)
    tables = [t for t in result.constant_tables if t.kind == "base64_table"]
    assert len(tables) == 1
    table = tables[0]
    assert table.matched_algorithm == "base64_custom"
    assert table.diff_from_standard
    assert "2 处差异" in table.diff_from_standard
    assert "[62]" in table.diff_from_standard and "'+'→'-'" in table.diff_from_standard
    assert "[63]" in table.diff_from_standard and "'/'→'_'" in table.diff_from_standard
    assert table.confidence == "high"

    chain = result.chains[0]
    assert chain.detected_algorithm == "base64"
    assert chain.algorithm_variant == "modified_table"
    assert chain.is_invertible == "yes"
    assert table.id in chain.constant_tables

    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and inv
    custom = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    assert f"CUSTOM_TABLE = \"{custom}\"" in fwd.code
    assert "CUSTOM_TABLE" in fwd.code and "b64encode" in fwd.code
    assert "_REV_TRANS" in inv.code and "b64decode" in inv.code
    assert "魔改/自定义变体" in " ".join(fwd.warnings)
    assert fwd.assumptions and fwd.warnings


def test_aes_cbc_sbox_key_iv_and_skeletons(analyzer, sample):
    result = analyzer.analyze(sample("aes_cbc_O0"), force=True)
    sbox = next(t for t in result.constant_tables if t.kind == "sbox")
    assert sbox.matched_algorithm == "aes_sbox"
    assert sbox.size == 256 and sbox.values[:4] == bytes.fromhex("637c777b")
    key = next(t for t in result.constant_tables if t.matched_algorithm == "aes_key")
    iv = next(t for t in result.constant_tables if t.matched_algorithm == "aes_iv")
    assert key.values.hex() == "2b7e151628aed2a6abf7158809cf4f3c"
    assert iv.values.hex() == "000102030405060708090a0b0c0d0e0f"

    chain = result.chains[0]
    assert chain.detected_algorithm == "AES_CBC"
    assert chain.is_invertible == "yes"
    assert chain.steps[0].loop_info["iterations"] == 10
    assert {"sbox", "xor_key"} <= {t.kind for t in result.constant_tables}

    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and inv
    assert "AES-CBC" in fwd.code and "modes.CBC(IV)" in fwd.code
    assert 'KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")' in fwd.code
    assert 'IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")' in fwd.code
    assert "SBOX = bytes.fromhex(\"637c777b" in fwd.code
    assert "decryptor()" in inv.code and "modes.CBC(IV)" in inv.code
    assert fwd.placeholders == [] and inv.placeholders == []
    assert fwd.warnings and inv.warnings


def test_rc4_ksa_prga_and_symmetric_skeletons(analyzer, sample):
    result = analyzer.analyze(sample("rc4_O0"), force=True)
    chain = result.chains[0]
    assert chain.detected_algorithm == "RC4"
    assert chain.is_invertible == "yes"
    kinds = [s.kind for s in chain.steps]
    assert kinds == ["swap", "xor"]
    ops = " ".join(s.operation for s in chain.steps)
    assert "KSA" in ops and "PRGA" in ops
    assert chain.steps[0].loop_info["iterations"] == 256
    assert chain.steps[1].loop_info["iterations"] is None
    key = next(t for t in result.constant_tables if t.matched_algorithm == "rc4_key")
    assert key.values.hex() == "1337cafebabedead0011223344556677"

    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and inv
    for skel in (fwd, inv):
        assert "KEY = bytes.fromhex(\"1337cafebabedead0011223344556677\")" in skel.code
        assert "for i in range(256)" in skel.code
        assert "S[i], S[j] = S[j], S[i]" in skel.code
        assert "out.append(byte ^ S[(S[i] + S[j]) & 0xFF])" in skel.code
        assert "def transform" in skel.code or "def inverse" in skel.code
    assert "KSA" in fwd.code and "PRGA" in fwd.code
    assert result.skeleton(chain.id, "solve") is None
    assert any("循环次数运行时确定，请确认" in w for w in fwd.warnings)


def test_runtime_loop_iterations_none_low_and_warning(analyzer, sample):
    result = analyzer.analyze(sample("runtime_loop_O0"), force=True)
    chain = result.chains[0]
    step = chain.steps[0]
    assert step.loop_info["iterations"] is None
    assert step.confidence == "low"
    assert chain.confidence == "low"
    assert "循环次数运行时确定，请确认" in chain.limitations
    fwd = result.skeleton(chain.id, "forward")
    assert fwd and "循环次数运行时确定，请确认" in fwd.warnings
    assert "iterations=None" in fwd.code


def test_hash_algorithms_are_non_invertible(analyzer, sample):
    for name, algo in (("hash_crc_O0", "CRC32"), ("hash_md5_O0", "MD5")):
        result = analyzer.analyze(sample(name), force=True)
        chain = result.chains[0]
        assert chain.detected_algorithm == algo
        assert chain.is_invertible == "no"
        assert result.skeleton(chain.id, "inverse") is None
        fwd = result.skeleton(chain.id, "forward")
        assert fwd is not None
        assert "不可逆，需字典/爆破/碰撞" in " ".join(fwd.warnings)
        assert "不可逆" in " ".join(chain.limitations)
        assert result.skeleton(chain.id, "solve") is None
        assert any(t.is_invertible == "no" for t in result.algorithms if t.name == algo)


def test_modified_aes_sbox_diff_count_and_first_five(analyzer, sample):
    result = analyzer.analyze(sample("sbox_modified_O0"), force=True)
    table = next(t for t in result.constant_tables if t.kind == "sbox")
    assert table.matched_algorithm == "aes_sbox_modified"
    assert table.confidence == "medium"
    assert table.diff_from_standard
    assert "8 处差异" in table.diff_from_standard
    for marker in ("[17]", "[42]", "[99]", "[128]", "[173]"):
        assert marker in table.diff_from_standard
    assert len(table.values) == 256
    chain = result.chains[0]
    assert chain.steps[0].kind == "sbox"
    fwd = result.skeleton(chain.id, "forward")
    assert fwd and "SBOX = bytes.fromhex(" in fwd.code
    assert "AES S-box: 8 处差异" in fwd.code


def test_multi_step_chain_order_and_composition(analyzer, sample):
    result = analyzer.analyze(sample("multi_stage_O0"), force=True)
    chain = result.chains[0]
    assert chain.name == "multi_stage"
    assert chain.detected_algorithm == "multi_stage"
    assert chain.is_invertible == "yes"
    assert [s.kind for s in chain.steps] == ["xor", "sbox", "permute"]
    assert [s.order for s in chain.steps] == [1, 2, 3]
    assert len(chain.constant_tables) == 2

    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and inv
    pos1, pos2, pos3 = (fwd.code.index(f"def step_{i}_fwd") for i in (1, 2, 3))
    assert pos1 < pos2 < pos3
    call1 = fwd.code.index("data = step_1_fwd(data)")
    call2 = fwd.code.index("data = step_2_fwd(data)")
    call3 = fwd.code.index("data = step_3_fwd(data)")
    assert call1 < call2 < call3
    inv_call3 = inv.code.index("data = step_3_inv(data)")
    inv_call2 = inv.code.index("data = step_2_inv(data)")
    inv_call1 = inv.code.index("data = step_1_inv(data)")
    assert inv_call3 < inv_call2 < inv_call1
    assert "PERM = [" in fwd.code and "SBOX = bytes.fromhex(" in fwd.code
    assert result.skeleton(chain.id, "solve") is None
    assert fwd.assumptions and fwd.warnings and inv.assumptions and inv.warnings


def test_feistel_structure_rounds_and_skeletons(analyzer, sample):
    result = analyzer.analyze(sample("feistel_O0"), force=True)
    chain = result.chains[0]
    assert chain.detected_algorithm == "Feistel"
    assert chain.is_invertible == "yes"
    assert len(chain.steps) == 1
    step = chain.steps[0]
    assert step.kind == "feistel_round"
    assert step.loop_info["iterations"] == 16
    assert "16" in step.operation
    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and inv
    assert "ROUNDS = 16" in fwd.code and "def f_function" in fwd.code
    assert "left, right = right, left ^ f_function(right, ROUND_KEYS[round_index])" in fwd.code
    assert "for round_index in range(ROUNDS - 1, -1, -1)" in inv.code
    assert "{F_FUNCTION}" in fwd.code or "F 函数" in fwd.code
    assert fwd.assumptions and fwd.warnings and inv.assumptions and inv.warnings


def test_unresolved_indirect_call_step(analyzer, sample):
    result = analyzer.analyze(sample("unresolved_O0"), force=True)
    chain = result.chains[0]
    unknown = [s for s in chain.steps if s.kind == "unknown"]
    assert len(unknown) == 1
    assert unknown[0].confidence == "low"
    assert unknown[0].loop_info is None
    assert "存在未解析步骤，链可能不完整" in chain.limitations
    assert chain.is_invertible == "unknown"
    fwd = result.skeleton(chain.id, "forward")
    inv = result.skeleton(chain.id, "inverse")
    assert fwd and "# TODO: 未解析步骤" in fwd.code
    assert inv and "# TODO: 未解析步骤" in inv.code
    assert "存在未解析步骤，链可能不完整" in " ".join(fwd.warnings)


def test_packer_or_smc_warning_logged(analyzer, sample, tmp_path, monkeypatch):
    # Rename the .text section to UPX1 in a copy of the ELF shstrtab.  This is
    # a metadata-only mutation used to exercise the packer/SMC warning path.
    from elftools.elf.elffile import ELFFile
    raw = bytearray(sample("xor_loop_O0").read_bytes())
    elf = ELFFile(__import__("io").BytesIO(bytes(raw)))
    shstr = elf.get_section_by_name(".shstrtab")
    start = shstr.header["sh_offset"]
    blob = bytes(raw[start : start + shstr.header["sh_size"]])
    pos = blob.find(b".text\x00")
    assert pos >= 0
    raw[start + pos : start + pos + 6] = b"UPX1\x00\x00"
    patched = tmp_path / "xor_upx.elf"
    patched.write_bytes(raw)
    image = load_binary(patched)
    assert any("Packed?" in p for p in image.info.protections)
    result = analyzer.analyze(patched, force=True)
    joined = " ".join(result.warnings) + " " + " ".join(l.message for l in result.logs)
    assert "分析可能失效" in joined
    assert any(l.level == "warn" and "加壳/SMC" in l.message for l in result.logs)


def test_simple_add_and_permute_solve_skeletons(analyzer, sample):
    add_result = analyzer.analyze(sample("add_loop_O0"), force=True)
    add_chain = add_result.chains[0]
    assert add_chain.steps[0].kind == "add"
    assert add_chain.is_invertible == "yes"
    add_fwd = add_result.skeleton(add_chain.id, "forward")
    add_inv = add_result.skeleton(add_chain.id, "inverse")
    add_solve = add_result.skeleton(add_chain.id, "solve")
    assert add_fwd and add_inv and add_solve
    assert "CONST = 0x3" in add_fwd.code and "v + CONST" in add_fwd.code
    assert "v - CONST" in add_inv.code
    assert add_solve.direction == "solve" and "TARGET = bytes.fromhex(" in add_solve.code
    assert "bytes((b - 0x03) & 0xff for b in data)" in add_solve.code

    perm_result = analyzer.analyze(sample("perm_loop_O0"), force=True)
    perm_chain = perm_result.chains[0]
    assert perm_chain.steps[0].kind == "permute"
    assert perm_chain.is_invertible == "yes"
    perm_fwd = perm_result.skeleton(perm_chain.id, "forward")
    perm_inv = perm_result.skeleton(perm_chain.id, "inverse")
    perm_solve = perm_result.skeleton(perm_chain.id, "solve")
    assert perm_fwd and perm_inv and perm_solve
    assert "out[base + i] = data[base + PERM[i]]" in perm_fwd.code
    assert "out[base + i] = data[base + INV[i]]" in perm_inv.code
    assert "def _unpermute(data: bytes)" in perm_solve.code
    assert "data = _unpermute(data)" in perm_solve.code
    assert "PERM = [" in perm_solve.code and "TARGET = bytes.fromhex(" in perm_solve.code
