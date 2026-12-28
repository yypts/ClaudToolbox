"""Offscreen regression tests for the Qt chunk data editor (ASCII/HEX)."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from heap_tui.gui.app import HeapGuiApp


def test_ascii_view_roundtrip_preserves_binary_data():
    app = HeapGuiApp()
    app.controller.do_malloc("0x40")
    app.refresh_all()
    cid = app.controller.selected_chunk_id
    original = app.controller.state.chunks[cid].data

    app.mode_combo.setCurrentText("ascii")
    assert app.data_box.toPlainText() == "." * len(original)

    app.mode_combo.setCurrentText("hex")
    app._on_apply_chunk()
    assert app.controller.state.chunks[cid].data == original


def test_ascii_edit_applies_text():
    app = HeapGuiApp()
    app.controller.do_malloc("0x40")
    app.refresh_all()
    cid = app.controller.selected_chunk_id

    app.mode_combo.setCurrentText("ascii")
    app.data_box.setPlainText("HELLO")
    app._on_apply_chunk()
    assert app.controller.state.chunks[cid].data.startswith(b"HELLO")
    assert app.controller.last_feedback
