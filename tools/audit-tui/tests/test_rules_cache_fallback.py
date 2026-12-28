from __future__ import annotations

import time
from pathlib import Path

import audit_tui.core.config as config_module
from audit_tui.core.config import Config
from audit_tui.core.project import ProjectBuilder
from tests.helpers import build_project


def _write_js_project(project: Path) -> None:
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (project / "app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/x', handler);\n"
        "function handler(req, res) { return req.query.x; }\n"
    )
    (project / "util.js").write_text(
        "function helper(x) { return x; }\n"
        "module.exports = { helper };\n"
    )


def test_user_rules_override_project_rules(tmp_path, monkeypatch):
    home = tmp_path / "home" / ".audit-tui"
    monkeypatch.setattr(config_module, "AUDIT_HOME", home)
    project = tmp_path / "project"
    _write_js_project(project)
    (project / "app.js").write_text(
        (project / "app.js").read_text()
        + "app.special('/custom', specialHandler);\n"
        + "function specialHandler(req, res) { return 'ok'; }\n"
    )
    rule = """rules:
  - id: custom-special
    languages: [js, ts]
    kind: http_route
    framework: {framework}
    pattern: |-
      app\\.special\\(\\s*['"](?P<route>[^'"]+)['"]\\s*,\\s*(?P<handler>[A-Za-z_$][\\w$]*)\\)
    confidence: high
    notes: {origin} extension
"""
    project_rules = project / ".audit-tui" / "rules"
    project_rules.mkdir(parents=True)
    (project_rules / "entries.yaml").write_text(
        rule.format(framework="project", origin="project")
    )
    user_rules = home / "rules"
    user_rules.mkdir(parents=True)
    (user_rules / "entries.yaml").write_text(
        rule.format(framework="user", origin="user")
    )
    config = Config(cache_dir=str(tmp_path / "cache"), parse_mode="auto")
    graph = ProjectBuilder(project, config, mode="fallback").build()
    entries = [
        entry for entry in graph.entries if entry.handler_name == "specialHandler"
    ]
    assert entries, "custom rule did not produce an entry"
    assert entries[0].framework == "user"
    assert "规则来源 user" in entries[0].notes
    assert "custom-special" in entries[0].notes


def test_cache_reuses_unchanged_files_only(tmp_path):
    project = tmp_path / "cacheproj"
    _write_js_project(project)
    config = Config(cache_dir=str(tmp_path / "cache"), parse_mode="fallback")
    first = ProjectBuilder(project, config, mode="fallback").build()
    assert first.stats["cache_hits"] == 0
    assert first.stats["cache_misses"] == 2
    assert first.stats["cache_hit_rate"] == 0.0

    time.sleep(0.01)
    (project / "util.js").write_text(
        "function helper(x) { return x + 1; }\n"
        "module.exports = { helper };\n"
    )
    second = ProjectBuilder(project, config, mode="fallback").build()
    assert second.stats["cache_hits"] == 1
    assert second.stats["cache_misses"] == 1
    assert second.stats["cache_hit_rate"] == 0.5
    assert not (project / ".audit-tui" / "cache").exists()


def test_force_fallback_and_labels(tmp_path):
    project = tmp_path / "fallbackproj"
    project.mkdir()
    (project / "app.js").write_text(
        "function outer(x) {\n"
        "  function inner(y) { return eval(y); }\n"
        "  return inner(x);\n"
        "}\n"
        "outer(1);\n"
    )
    graph = build_project(project, tmp_path, mode="fallback")
    assert graph.mode == "fallback"
    assert graph.stats["mode_label"] == "降级模式，准确度较低"
    assert graph.mode_label == "降级模式，准确度较低"
    assert all(source.parse_mode == "fallback" for source in graph.files.values())
    assert "eval" in {call.callee_simple for call in graph.calls}
    app = next(source for source in graph.files.values() if source.path == "app.js")
    assert any("跳过嵌套函数" in item for item in app.parse_errors)


def test_cli_parser_has_fallback_switch():
    from audit_tui.main import build_parser

    args = build_parser().parse_args(["--fallback", "some/dir"])
    assert args.fallback is True
    assert args.path == "some/dir"
    assert build_parser().parse_args(["--mode", "treesitter"]).mode == "treesitter"


def test_config_rejects_cache_outside_audit_home(tmp_path):
    config_path = tmp_path / "config.yaml"
    outside = tmp_path / "outside-cache"
    config_path.write_text(
        "cache_dir: " + str(outside) + "\n"
        "parse_mode: fallback\n"
    )
    config = Config.load(config_path)
    assert any("cache_dir" in error for error in config.errors)
    assert not str(outside) in config.cache_dir
