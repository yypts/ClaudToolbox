from __future__ import annotations

from tests.helpers import build_project, entry_by_route


def _path_for(graph, route: str, category: str, kind: str = "http_route"):
    entry = entry_by_route(graph, route, kind)
    for path in graph.paths:
        sink = next(item for item in graph.sinks if item.id == path.sink)
        if path.entry == entry.id and sink.category == category:
            return path
    raise AssertionError(f"no {category} path for {route}")


def test_express_paths_hops_branches_and_confidence(express_demo, tmp_path):
    graph = build_project(express_demo, tmp_path)
    command = _path_for(graph, "GET /run", "command_exec")
    assert command.confidence == "high"
    assert len(command.hops) == 1
    assert command.sanitizers_seen == []

    order = _path_for(graph, "POST /orders", "code_exec")
    assert order.confidence == "medium"
    assert any("if (order.template)" in condition for condition in order.control_flow)
    assert any("分支可达性未分析" in risk for risk in order.false_positive_risks)

    users = _path_for(graph, "GET /users/:id", "deserialization")
    assert users.confidence == "medium"
    assert len(users.hops) == 3
    assert any("跨函数跟踪深度有限" in risk for risk in users.false_positive_risks)
    assert any("运行时校验" in risk for risk in users.false_positive_risks)


def test_every_path_has_false_positive_caveats(express_demo, tmp_path):
    graph = build_project(express_demo, tmp_path)
    assert graph.paths
    for path in graph.paths:
        joined = " ".join(path.false_positive_risks)
        assert "别名" in joined
        assert "跨函数跟踪深度有限" in joined
        assert "运行时校验" in joined


def test_sanitizer_path_is_medium_and_kept(tmp_path):
    project = tmp_path / "php"
    project.mkdir()
    (project / "a.php").write_text(
        "<?php\n"
        "$name = $_GET['name'];\n"
        "system(htmlspecialchars($name));\n"
    )
    graph = build_project(project, tmp_path, mode="fallback")
    path = _path_for(graph, "direct:a.php", "command_exec", kind="direct_php")
    assert "htmlspecialchars" in path.sanitizers_seen
    assert path.confidence == "medium"
    assert any("已检测到净化函数" in risk for risk in path.false_positive_risks)


def test_try_catch_path_is_low(tmp_path):
    project = tmp_path / "js"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (project / "app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "function risky(req, res) {\n"
        "  const value = req.query.value;\n"
        "  try {\n"
        "    eval(value);\n"
        "  } catch (err) {\n"
        "    console.log(err);\n"
        "  }\n"
        "}\n"
        "app.get('/risky', risky);\n"
    )
    graph = build_project(project, tmp_path)
    path = _path_for(graph, "GET /risky", "code_exec")
    assert path.confidence == "low"
    assert any("try" in condition or "catch" in condition for condition in path.control_flow)
    assert any("try/catch" in risk for risk in path.false_positive_risks)


def test_property_assignment_sink_and_path(tmp_path):
    project = tmp_path / "dom"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (project / "app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "function show(req, res) {\n"
        "  const html = req.query.html;\n"
        "  document.getElementById('out').innerHTML = html;\n"
        "}\n"
        "app.get('/show', show);\n"
    )
    graph = build_project(project, tmp_path)
    sink = next(item for item in graph.sinks if item.name == "innerHTML")
    assert sink.category == "xss"
    assert sink.call_id == ""
    assert sink.argument == "html"
    path = _path_for(graph, "GET /show", "xss")
    assert path.confidence == "high"
    assert path.hops[0] == entry_by_route(graph, "GET /show").function
