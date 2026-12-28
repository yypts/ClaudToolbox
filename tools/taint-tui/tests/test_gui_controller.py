"""Headless tests for the UI-independent TaintController."""
from __future__ import annotations

from taint_tui.controller import (
    TaintController,
    collect_config,
    full_detail_text,
    path_preview_text,
)
from taint_tui.core.config import AppConfig
from tests.conftest import SAMPLES


def _controller(tmp_path, config) -> TaintController:
    return TaintController(
        str(SAMPLES / "system_arg"),
        config=config,
        config_path=str(tmp_path / "config.yaml"),
        use_cache=True,
    )


def test_analyze_populates_views_and_cache(tmp_path, config):
    ctrl = _controller(tmp_path, config)
    assert ctrl.analyze()
    assert ctrl.result is not None
    top = ctrl.topbar_text()
    assert "ELF" in top and "x86_64" in top and "静态传播" in top and "缓存" in top
    assert "Sink 2" in top and "路径 2" in top
    assert len(ctrl.source_labels()) == 2
    assert len(ctrl.path_labels()) == 2
    assert len(ctrl.sink_labels()) == 2

    assert ctrl.disasm_lines
    joined = "\n".join(ctrl.disasm_lines)
    assert "SRC src_0002" in joined
    assert "SINK sink_0001" in joined
    assert "PATH path_0001" in joined
    assert ctrl.cfg_lines
    assert ctrl.cfg_title.startswith("CFG")

    assert "path_0001" in ctrl.path_preview
    assert "TAINTPATH" in ctrl.path_detail
    assert ctrl.selected_path_id == "path_0001"

    # Second run should hit the cache.
    ctrl2 = _controller(tmp_path, config)
    assert ctrl2.analyze()
    assert ctrl2.cache_hit is True
    assert "缓存命中" in ctrl2.cache_status
    assert "缓存命中" in ctrl2.topbar_text()


def test_path_selection_and_navigation(tmp_path, config):
    ctrl = _controller(tmp_path, config)
    assert ctrl.analyze()
    paths = [path.id for path in ctrl.result.paths]
    assert len(paths) >= 2
    assert ctrl.select_path(paths[1])
    assert ctrl.selected_path_id == paths[1]
    assert paths[1] in ctrl.path_preview

    source = ctrl.result.sources[0]
    assert ctrl.navigate_to(source.address, source.function)
    assert ctrl.selected_address == source.address
    assert ctrl.selected_function_id == source.function
    assert "SRC" in "\n".join(ctrl.disasm_lines)


def test_disasm_search_filter_and_cfg_hotspot(tmp_path, config):
    ctrl = _controller(tmp_path, config)
    assert ctrl.analyze()
    ctrl.search_disasm("call")
    assert ctrl.disasm_title
    ctrl.search_disasm("")
    assert ctrl.disasm_lines
    ctrl.search_disasm("zzzz_no_match")
    assert ctrl.disasm_lines == []
    ctrl.clear_disasm_search()
    assert ctrl.disasm_lines

    # CFG marks blocks visited by the selected path.
    path = ctrl.result.paths[0]
    ctrl.select_path(path.id)
    assert any("★" in line for line in ctrl.cfg_lines) or "路径热点" in "\n".join(ctrl.cfg_lines)


def test_collect_config_clamps_values():
    base = AppConfig()
    cfg, enabled = collect_config(
        base,
        depth="2", paths="0", rounds="99",
        angr_enabled=True, angr_available=False,
        angr_timeout="0", angr_steps="0", angr_states="999999",
    )
    assert cfg.max_propagation_depth == 4
    assert cfg.max_paths == 1
    assert cfg.max_rounds == 32
    assert enabled is False and cfg.angr_enabled is False
    assert cfg.angr_timeout == 1.0
    assert cfg.angr_max_steps == 1
    assert cfg.angr_max_states == 4096


def test_detail_text_placeholders():
    assert "尚未选中传播路径" in full_detail_text(None, None)
    assert "未选中 TaintPath" in path_preview_text(None, None)
