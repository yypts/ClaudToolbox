"""Headless tests for the UI-independent AuditController."""
from __future__ import annotations

from audit_tui.controller import AuditController
from audit_tui.core.config import Config


def _controller(tmp_path) -> AuditController:
    config = Config(cache_dir=str(tmp_path / "cache"), parse_mode="fallback")
    return AuditController(config=config, mode="fallback")


def _scan(tmp_path, demo) -> AuditController:
    ctrl = _controller(tmp_path)
    assert ctrl.scan(str(demo), "fallback")
    assert ctrl.last_error == ""
    return ctrl


def test_empty_controller_state(tmp_path):
    ctrl = _controller(tmp_path)
    assert ctrl.project is None
    assert "尚未打开项目" in ctrl.project_name_text()
    assert "使用 /open" in ctrl.stats_text()
    assert "无变换" not in ctrl.status_text()
    assert ctrl.path_summary_text() == ""
    assert ctrl.copy_feedback == "未选择路径"
    assert ctrl.load_source("nope.py") is False


def test_scan_and_default_selection(express_demo, tmp_path):
    ctrl = _scan(tmp_path, express_demo)
    assert ctrl.project is not None
    assert ctrl.project.mode == "fallback"
    assert "降级模式" in ctrl.mode_badge_text
    for label in ("文件", "函数", "入口", "路径", "耗时", "缓存"):
        assert label in ctrl.stats_text()
    for label in ("解析", "节点", "路径置信度", "进度", "复制"):
        assert label in ctrl.status_text()
    assert len(ctrl.entry_labels()) >= 5
    assert len(ctrl.path_labels()) >= 2
    assert ctrl.callgraph_rows
    assert "ENTRY" in ctrl.callgraph_rows[0][2] or "入口" in ctrl.callgraph_rows[0][2]
    assert ctrl.entry_tree_rows()
    assert ctrl.project_tree_rows()
    assert ctrl.rules_labels()


def test_filters_and_selection_flow(express_demo, tmp_path):
    ctrl = _scan(tmp_path, express_demo)
    opts = ctrl.entry_filter_options()
    assert opts["kind"][0] == "all"
    total_entries = len(ctrl.entry_labels())
    ctrl.entry_filters["confidence"] = "high"
    filtered = ctrl.entry_labels()
    assert len(filtered) <= total_entries
    ctrl.entry_filters["confidence"] = "all"

    entry = ctrl.project.entries[0]
    ctrl.select_entry(entry)
    assert ctrl.current_entry_id == entry.id
    assert "入口" in ctrl.status_node or "ENTRY" in ctrl.callgraph_rows[0][2]
    assert ctrl.source_text

    sink = ctrl.project.sinks[0]
    ctrl.select_sink(sink)
    assert ctrl.current_sink_id == sink.id
    assert "Sink" in ctrl.status_node

    path = ctrl.sorted_paths()[0]
    ctrl.select_path(path)
    assert ctrl.current_path_id == path.id
    assert path.id in ctrl.path_details_text
    assert ctrl.control_flow_text
    assert ctrl.path_tree_rows
    assert ctrl.status_confidence == path.confidence


def test_source_view_and_rules(express_demo, tmp_path):
    ctrl = _scan(tmp_path, express_demo)
    rows = ctrl.project_tree_rows()
    file_row = next(row for row in rows if row[0] == "file")
    assert ctrl.load_source(file_row[1], 1, context="项目文件")
    assert "sink" in ctrl.source_header
    assert ctrl.source_text

    labels = ctrl.rules_labels()
    assert labels
    detail = ctrl.rule_detail(labels[0][0])
    assert "来源" in detail
    filtered = ctrl.rules_labels("sink")
    assert isinstance(filtered, list)


def test_path_summary_and_unresolved_rows(express_demo, tmp_path):
    ctrl = _scan(tmp_path, express_demo)
    path = ctrl.sorted_paths()[0]
    ctrl.select_path(path)
    summary = ctrl.path_summary_text()
    assert "audit-tui" in summary and path.id in summary
    assert "explanation:" in summary
    assert isinstance(ctrl.unresolved_rows(), list)
