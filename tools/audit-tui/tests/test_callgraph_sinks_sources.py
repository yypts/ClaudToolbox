from __future__ import annotations

from tests.helpers import build_project, function_named


def test_cross_file_callgraph_and_require_alias(express_demo, tmp_path):
    graph = build_project(express_demo, tmp_path)
    get_user = function_named(graph, "getUser")
    find_user = function_named(graph, "findUser")
    find = next(
        function
        for function in graph.functions.values()
        if function.file == "db/index.js" and function.name == "find"
    )
    assert find_user.id in graph.callgraph[get_user.id]
    assert find.id in graph.callgraph[find_user.id]
    alias_call = next(
        call
        for call in graph.calls
        if call.caller == get_user.id and call.callee_simple == "find"
    )
    assert alias_call.callee_resolved == find_user.id
    assert "导入别名" in alias_call.resolution_note


def test_unresolved_dynamic_calls(tmp_path):
    project = tmp_path / "dyn"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (project / "app.js").write_text(
        "const express = require('express');\n"
        "const app = express();\n"
        "function dyn(name, x) {\n"
        "  window[name](x);\n"
        "  eval(x);\n"
        "  return new Function(x);\n"
        "}\n"
        "function pyget(obj, key) { return getattr(obj, key); }\n"
    )
    (project / "mod.py").write_text(
        "def pyget(obj, key):\n"
        "    return getattr(obj, key)\n"
    )
    graph = build_project(project, tmp_path, mode="fallback")
    unresolved = {call.callee_name for call in graph.unresolved_calls}
    assert "window[name]" in unresolved
    assert "eval" in unresolved
    assert "getattr" in unresolved
    dynamic = [call for call in graph.unresolved_calls if call.is_dynamic]
    assert any(call.callee_name == "eval" for call in dynamic)
    assert all(
        "动态" in call.resolution_note or "dynamic" in call.resolution_note.lower()
        for call in dynamic
    )


def test_sink_categories_literal_and_json_parse(tmp_path):
    project = tmp_path / "sinks"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (project / "app.js").write_text(
        "const express = require('express');\n"
        "const { exec } = require('child_process');\n"
        "const app = express();\n"
        "function literal() { eval(\"2 + 2\"); }\n"
        "app.get('/run', function run(req, res) {\n"
        "  const cmd = req.query.cmd;\n"
        "  exec(cmd);\n"
        "  JSON.parse(cmd);\n"
        "});\n"
    )
    graph = build_project(project, tmp_path)
    assert any(
        sink.category == "command_exec"
        and sink.name == "exec"
        and sink.severity == "high"
        for sink in graph.sinks
    )
    assert any(
        sink.category == "deserialization"
        and sink.name == "parse"
        and sink.severity == "low"
        for sink in graph.sinks
    )
    assert any(
        sink.category == "code_exec"
        and sink.name == "eval"
        and sink.severity == "info"
        for sink in graph.sinks
    )


def test_sources_express_and_php(express_demo, laravel_demo, tmp_path):
    graph = build_project(express_demo, tmp_path / "ex")
    expressions = {source.expression for source in graph.sources}
    assert "req.query.id" in expressions
    assert "req.body.template" in expressions
    assert any(source.kind == "http_param" for source in graph.sources)
    php_graph = build_project(laravel_demo, tmp_path / "lar")
    assert any(
        source.file == "legacy.php"
        and source.kind == "http_param"
        and "$_GET" in source.expression
        for source in php_graph.sources
    )


def test_java_response_writer_and_v_html_statement_sinks(tmp_path):
    project = tmp_path / "domjava"
    project.mkdir()
    (project / "X.java").write_text(
        "public class X {\n"
        "  public void out(javax.servlet.http.HttpServletResponse response, String name) throws Exception {\n"
        "    response.getWriter().print(name);\n"
        "  }\n"
        "}\n"
    )
    (project / "V.js").write_text(
        "function render(userHtml) {\n"
        "  return `<div v-html=\"${userHtml}\"></div>`;\n"
        "}\n"
    )
    graph = build_project(project, tmp_path, mode="fallback")
    java = [sink for sink in graph.sinks if sink.file == "X.java"]
    assert any(sink.category == "xss" and sink.name == "print" for sink in java)
    assert any(
        sink.file == "V.js" and sink.name == "v-html" and sink.category == "xss"
        for sink in graph.sinks
    )
    # A chained member call is recovered with its full receiver expression.
    assert any(
        call.expression == "response.getWriter().print" for call in graph.calls
    )
