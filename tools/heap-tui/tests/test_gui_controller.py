"""Headless tests for the UI-independent HeapController and bin helpers."""
from __future__ import annotations

from heap_tui.controller import HeapController
from heap_tui.core import ops
from heap_tui.gui.bin_inspector import bin_summary, build_bin_entries


def test_controller_initial_state_and_status():
    ctrl = HeapController()
    assert ctrl.state.glibc_version == "2.31"
    assert len(ctrl.paths) >= 18
    assert "glibc 2.31" in ctrl.status_text()
    assert ctrl.selected_chunk_id == "TOP"


def test_controller_malloc_free_version_switch():
    ctrl = HeapController()
    for _ in range(2):
        ctrl.do_malloc("0x40")
    ctrl.do_free("0")
    ctrl.do_free("1")
    assert ctrl.state.tcache == {5: ["1", "0"]}
    ctrl.change_version("2.23")
    assert ctrl.state.glibc_version == "2.23"
    assert ctrl.state.tcache == {}
    assert ctrl.state.fastbin[5] == ["1", "0"]
    paths = {p.id: p for p in ctrl.paths}
    assert paths["fastbin_dup"].feasibility == "partial"


def test_controller_preset_and_edit():
    ctrl = HeapController()
    ctrl.apply_preset("fastbin_dup")
    ctrl.do_malloc("0x40")
    ctrl.select_chunk("0")
    ctrl.do_edit("0", "ascii:ABCD")
    assert ctrl.state.chunks["0"].data.startswith(b"ABCD")
    assert ctrl.last_feedback


def test_bin_entries_and_summary():
    ctrl = HeapController()
    for _ in range(2):
        ctrl.do_malloc("0x40")
    ctrl.do_free("0")
    ctrl.do_free("1")
    entries = build_bin_entries(ctrl.state)
    assert any(entry.chunk_id in {"0", "1"} for entry in entries)
    summary = bin_summary(ctrl.state, entries)
    assert "tcache" in summary and "top" in summary


def test_locate_chunk_from_bin_inspector():
    ctrl = HeapController()
    ctrl.do_malloc("0x40")
    ctrl.locate_chunk_from_bin_inspector("0")
    assert ctrl.selected_chunk_id == "0"
    assert "Bin 检查器" in ctrl.last_feedback
