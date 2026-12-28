"""Headless tests for the UI-independent controller and GUI helpers."""
from __future__ import annotations

from postexp_tui.controller import WorkbenchController
from postexp_tui.gui_helpers import (
    char_offset_from_line_col,
    clamp_cursor,
    line_col_from_char_offset,
    window_geometry,
)


def test_controller_starts_with_redis(builtin_registry):
    ctrl = WorkbenchController(registry=builtin_registry)
    assert ctrl.current_service_id == "redis"
    ids = [opt[1] for opt in ctrl.service_options()]
    assert "redis" in ids and len(ids) > 1


def test_controller_switch_service_and_stage(builtin_registry):
    ctrl = WorkbenchController(
        registry=builtin_registry, initial_service="mongodb"
    )
    assert ctrl.current_service_id == "mongodb"
    ctrl.switch_service("redis")
    assert ctrl.current_service_id == "redis"
    assert ctrl.stage_options()
    assert ctrl.echo_options()


def test_controller_apply_vector_updates_preview(builtin_registry):
    ctrl = WorkbenchController(registry=builtin_registry)
    vectors = builtin_registry.vectors_for("redis")
    assert vectors
    ctrl.apply_vector(vectors[0].id)
    assert ctrl.chain
    assert ctrl.chain_tags()
    assert isinstance(ctrl.last_preview, str)


def test_controller_assumption_toggle(builtin_registry):
    ctrl = WorkbenchController(registry=builtin_registry)
    rows = ctrl.assumption_rows()
    assert rows
    first = rows[0].id
    ctrl.set_assumption(first, True)
    assert first in ctrl.selected_assumption_ids()
    ctrl.set_assumption(first, False)
    assert first not in ctrl.selected_assumption_ids()
    assert isinstance(ctrl.recommendation_view().entries, list)


def test_controller_encoder_roundtrip(builtin_registry):
    ctrl = WorkbenchController(registry=builtin_registry)
    ctrl.on_encoder_source_changed("a b")
    ctrl.set_encoder_op("url_encode")
    assert ctrl.encoder_last_ok
    assert ctrl.encoder_last_result == "a%20b"


def test_gui_helpers_offset_roundtrip():
    text = "line1\nline2\n"
    assert char_offset_from_line_col(text, 1, 0) == 0
    assert char_offset_from_line_col(text, 2, 0) == 6
    assert line_col_from_char_offset(text, 8) == (2, 2)
    assert clamp_cursor(-5, len(text)) == 0
    assert clamp_cursor(999, len(text)) == len(text)


def test_gui_helpers_window_geometry():
    geom = window_geometry(1920, 1080)
    assert "x" in geom and "+" in geom
    assert window_geometry(800, 600)
