"""Headless tests for the UI-independent vol3-tui controller and models."""

from __future__ import annotations

from pathlib import Path

from vol3_tui.config import AppConfig
from vol3_tui.controller import ResultsModel, Vol3Controller
from vol3_tui.gui import Vol3GuiApp  # import must not create a Tk root
from vol3_tui.volatility_service import TableData


def test_results_model_filter_sort_paginate_and_export():
    model = ResultsModel(page_size=500)
    table = TableData.from_rows(
        ["ID", "Name"], [[index, f"row {index}"] for index in range(1, 1202)]
    )
    model.set_table(table, title="结果 · pages")
    assert model.page_count == 3
    assert model.page == 0
    assert len(model.displayed_rows) == 500
    assert model.displayed_rows[0][1][0] == 1
    assert model.page_info == "1/3"
    assert "显示 1–500 行" in model.count_text()

    assert model.next_page()
    assert model.page == 1
    assert model.displayed_rows[0][1][0] == 501
    assert model.copy_cell(0, 1) == ("Name", "row 501")
    assert len(model.table_for_export(False).rows) == 1201
    assert model.next_page()
    assert model.page == 2 and len(model.displayed_rows) == 201
    assert "显示 1001–1201 行" in model.count_text()
    assert model.previous_page() and model.page == 1
    assert model.previous_page() and model.page == 0

    assert model.set_query("row 1199")
    assert model.page == 0 and model.page_count == 1
    assert len(model.displayed_rows) == 1
    assert "匹配 1 / 共 1201 行" in model.count_text()
    assert model.set_query("")
    assert model.page_count == 3

    model.set_table(TableData.from_rows(
        ["PID", "Name", "Note"],
        [[3, "gamma", "third"], [1, "alpha", "first"], [2, "beta", "second"]],
    ))
    model.set_query("beta")
    assert model.filtered_count == 1
    assert model.table_for_export(True).rows == [[2, "beta", "second"]]
    model.set_query("")
    model.toggle_sort(0)
    assert [row[0] for row in model.table_for_export(False).rows] == [1, 2, 3]
    model.toggle_sort(0)
    assert [row[0] for row in model.table_for_export(False).rows] == [3, 2, 1]
    title, body = model.details_for(0)
    assert "行详情" in title and "PID" in body


def test_hexdump_ascii_columns_and_copy():
    from volatility3.framework.renderers import format_hints

    table = TableData.from_rows(
        ["PID", "Secret"], [[7, format_hints.HexBytes(bytes(range(0x30, 0x80)))]]
    )
    assert table.columns == ["PID", "Secret (hex)", "Secret (ASCII)"]
    model = ResultsModel()
    model.set_table(table, title="结果 · hexdump")
    assert len(model.displayed_rows) == 1
    hex_name, hex_value = model.copy_cell(0, 1)
    assert hex_name == "Secret (hex)"
    assert hex_value.startswith("30 31 32 33")
    assert hex_value.count("\n") == 4
    ascii_name, ascii_value = model.copy_cell(0, 2)
    assert ascii_name == "Secret (ASCII)"
    assert ascii_value.startswith("0123456789:;<=>?")
    assert "@ABCDEFGHIJKLMNO" in ascii_value
    assert "30 31" not in ascii_value
    assert model.copy_cell(0, 0) == ("PID", "7")


def test_controller_initial_state_and_symbol_dir_validation(tmp_path):
    image = tmp_path / "synthetic.raw"
    image.write_bytes(b"Linux version 6.1.0-test (builder@host) #1 SMP PREEMPT\n" + b"\x00" * 4096)
    ctrl = Vol3Controller(
        image_path=image,
        config=AppConfig(symbol_dirs=[], export_dir=str(tmp_path / "exports")),
        config_path=tmp_path / "config.toml",
        startup_warnings=["demo warning"],
        download_symbols=False,
    )
    assert ctrl.engine == "vol3"
    assert ctrl.engine_label() == "Volatility 3"
    assert ctrl.current_plugin_label() == "未选择插件"
    ctrl.show_image_loading()
    assert "正在读取镜像信息" in ctrl.image_info_text

    existing = tmp_path / "symbols"
    existing.mkdir()
    dirs, errors = Vol3Controller.validate_symbol_dirs_text(
        f"# comment\n{existing}\n\n{tmp_path / 'missing'}\n"
    )
    assert dirs == [str(existing)]
    assert len(errors) == 1 and "不是目录" in errors[0]

    assert ctrl.apply_symbol_dirs([str(existing)])
    assert ctrl.config.symbol_dirs == [str(existing)]
    assert (tmp_path / "config.toml").exists()
    assert not ctrl.apply_symbol_dirs([str(existing)])


def test_controller_presets_and_rules_of_job_state(tmp_path):
    from vol3_tui.volatility_service import ParameterSpec

    image = tmp_path / "synthetic.raw"
    image.write_bytes(b"Linux version\n")
    ctrl = Vol3Controller(
        image_path=image,
        config=AppConfig(symbol_dirs=[]),
        config_path=tmp_path / "config.toml",
    )
    specs = [
        ParameterSpec(name="sys-offset", kind="string", description="", optional=True),
        ParameterSpec(name="flag", kind="bool", description="", optional=True),
    ]
    from vol3_tui.plugin_catalog import PluginInfo

    plugin = PluginInfo(
        key="lsadump", shortcut="lsadump", os="windows",
        category="Windows / 凭据与安全", description="dump",
    )
    assert ctrl.presets_enabled(plugin, specs)
    assert ctrl.preset_save(plugin, "默认偏移", {"sys-offset": "0x11", "flag": True})
    assert ctrl.preset_names(plugin) == ["默认偏移"]
    assert ctrl.preset_load(plugin, "默认偏移") == {"sys-offset": "0x11", "flag": True}
    assert ctrl.preset_delete(plugin, "默认偏移")
    assert ctrl.preset_names(plugin) == []
    parsed = ctrl.parse_params(specs, {"sys-offset": "0x11", "flag": True})
    assert parsed["sys-offset"] == "0x11" and parsed["flag"] is True

    ctrl.log("info", "hello")
    assert "hello" in ctrl.log_text()
    assert ctrl.cancel_job() is False
    assert "没有正在运行的插件任务" in ctrl.feedback
    assert not ctrl.export_suggestions() == {}
    assert Vol3GuiApp is not None
