"""Headless tests for the UI-independent WorkbenchController."""
from __future__ import annotations

from algotrace_tui.controller import WorkbenchController
from algotrace_tui.core.analysis import Analyzer
from algotrace_tui.core.config import AppConfig


def _controller(tmp_path, sample_name: str) -> WorkbenchController:
    cfg = AppConfig.load(home=tmp_path / "home")
    return WorkbenchController(analyzer=Analyzer(config=cfg))


def _load(tmp_path, sample, name: str) -> WorkbenchController:
    ctrl = _controller(tmp_path, name)
    assert ctrl.analyze_path(str(sample(name)))
    return ctrl


def test_empty_controller_state():
    ctrl = WorkbenchController()
    assert ctrl.result is None
    assert "未加载目标" in ctrl.top_placeholder_text()
    assert "算法: —" in ctrl.algorithm_label()
    assert "无变换链" in ctrl.code_panels()["forward"]["summary"]
    assert "尚未加载分析结果" in ctrl.log_text()


def test_xor_flow_metadata_skeletons_and_status(tmp_path, sample):
    ctrl = _load(tmp_path, sample, "xor_loop_O0")
    assert ctrl.result is not None
    meta = ctrl.metadata_text()
    assert "xor_loop_O0" in meta and "elf/x86_64/64-bit" in meta
    assert "输入 1" in meta and "比较 1" in meta and "变换链 1" in meta
    assert "xor_single_byte" in meta
    status = ctrl.status_text()
    assert "函数 main" in status and "链 1" in status and "xor_single_byte" in status

    panels = ctrl.code_panels()
    assert "bytes(b ^ 0x5a for b in data)" in panels["forward"]["code"]
    assert "bytes(b ^ 0x5a for b in data)" in panels["inverse"]["code"]
    assert "TARGET = bytes.fromhex(" in panels["solve"]["code"]
    assert "def solve()" in panels["solve"]["code"]

    rows = ctrl.chain_items()
    kinds = [row[0] for row in rows]
    assert kinds[0] == "chain" and kinds.count("step") >= 1
    assert "input" in kinds and "compare" in kinds

    info, lines = ctrl.current_disasm()
    assert info and lines
    assert any("0x" in line for line in lines)


def test_constant_view_shows_modified_table_diff(tmp_path, sample):
    ctrl = _load(tmp_path, sample, "base64_custom_O0")
    assert ctrl.result.chains[0].detected_algorithm == "base64"
    tables = ctrl.const_labels()
    assert tables
    table_id = tables[0][0]
    assert ctrl.select_table(table_id)
    header, text = ctrl.const_view()
    assert "标准 vs 实际差异对比" in text
    assert "base64_table" in text
    assert "2 处差异" in text
    assert "[62]" in text and "'+'→'-'" in text
    assert "[63]" in text and "'/'→'_'" in text
    assert "十六进制 + ASCII 预览（64 字节，完整）" in text
    assert "CUSTOM_TABLE" in ctrl.code_panels()["forward"]["code"]


def test_compare_and_step_selection_disasm(tmp_path, sample):
    ctrl = _load(tmp_path, sample, "aes_cbc_O0")
    assert ctrl.result.chains[0].detected_algorithm == "AES_CBC"
    compare = ctrl.result.compare_points[0]
    assert ctrl.select_compare_point(compare.id)
    info, lines = ctrl.disasm_for_compare(compare)
    assert "memcmp" in info and "目标=已提取 32B" in info
    assert lines

    step = ctrl.result.chains[0].steps[0]
    assert ctrl.select_step(step.id)
    info, _lines = ctrl.current_disasm()
    assert "aes_cbc_encrypt" in info and step.kind in info
    fwd = ctrl.code_panels()["forward"]["code"]
    assert "AES-CBC" in fwd
    assert "modes.ECB()" not in fwd
    assert "modes.CBC(IV)" in fwd


def test_copy_feedback_and_log_text(tmp_path, sample):
    ctrl = _load(tmp_path, sample, "xor_loop_O0")
    assert "已复制正变换骨架" in ctrl.copy_feedback("forward", "x", True)
    assert "复制失败" in ctrl.copy_feedback("solve", "x", False)
    log = ctrl.log_text()
    assert "分析日志" in log and "limitations" in log
