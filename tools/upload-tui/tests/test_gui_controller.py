"""Headless tests for the UI-independent workbench controller and GUI helpers."""
from __future__ import annotations

from upload_tui.core.controller import (
    WorkbenchController,
    first_placeholder_in,
    jump_placeholder,
    location_to_offset,
    offset_to_location,
)
from upload_tui.core.registry import Registry
from upload_tui.gui.option_map import OptionMap


def _controller(tmp_path) -> WorkbenchController:
    registry = Registry(project_dir=tmp_path / "project", user_dir=tmp_path / "user")
    return WorkbenchController(registry)


def _refresh(ctrl: WorkbenchController, *, filename="shell.php", content="hello") -> None:
    payload = ctrl.build_base_payload(
        filename=filename,
        content_type="application/octet-stream",
        magic_text="",
        content=content,
    )
    outputs = ctrl.compute_refresh(ctrl.make_refresh_inputs(payload))
    ctrl.apply_refresh_outputs(outputs)


def test_offset_and_placeholder_helpers():
    text = "abc\ndef"
    assert location_to_offset(text, (0, 0)) == 0
    assert location_to_offset(text, (1, 0)) == 4
    assert offset_to_location(text, 5) == (1, 1)
    assert first_placeholder_in("{EXT}-{PAYLOAD}", 0, 14) == (0, 5)
    assert jump_placeholder("{A} {B}", 1, 4, 1) == (4, 7)


def test_option_map_roundtrip():
    option_map = OptionMap([("显示 A", "a"), ("显示 B", "b")])
    assert option_map.label_for("b") == "显示 B"
    assert option_map.value_for("显示 A") == "a"


def test_controller_chain_and_preview(tmp_path):
    ctrl = _controller(tmp_path)
    assert ctrl.set_transform_selected("ext_case_mix", True)
    _refresh(ctrl)
    assert "文件名: shell.PHP" in ctrl.preview_text
    assert ctrl.set_transform_selected("ext_case_mix", False)
    _refresh(ctrl)
    assert "ext_case_mix" not in ctrl.valid_selected_transform_ids()


def test_controller_strategy_and_assumptions(tmp_path):
    ctrl = _controller(tmp_path)
    strategies = ctrl.registry.strategies_in_order()
    assert strategies
    message = ctrl.apply_strategy(strategies[0].id)
    assert message
    assert ctrl.selected_transform_ids
    assumptions = ctrl.registry.assumptions_in_order()
    assert ctrl.set_assumption_selected(assumptions[0].id, True)
    _refresh(ctrl)
    view = ctrl.recommendation_view()
    assert view.summary
    status = ctrl.status_snapshot(filename_fallback="shell.php")
    assert "技术链" in status.primary


def test_controller_templates_search_export(tmp_path):
    ctrl = _controller(tmp_path)
    _refresh(ctrl)
    view = ctrl.template_view()
    assert view.visible
    results = ctrl.search_results("大小写")
    assert results
    contents = ctrl.export_contents()
    assert "preview" in contents
