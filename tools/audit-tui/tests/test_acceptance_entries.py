from __future__ import annotations

from tests.helpers import build_project, entry_by_route


def test_express_route_and_middleware(express_demo, tmp_path):
    graph = build_project(express_demo, tmp_path)
    entry = entry_by_route(graph, "GET /users/:id")
    assert entry.kind == "http_route"
    assert entry.framework == "express"
    assert entry.confidence == "high"
    assert entry.handler_name == "getUser"
    assert any(
        item.kind == "middleware" and item.handler_name == "authMiddleware"
        for item in graph.entries
    )


def test_flask_route_and_main(flask_demo, tmp_path):
    graph = build_project(flask_demo, tmp_path)
    entry = entry_by_route(graph, "POST /login")
    assert entry.framework == "flask"
    assert entry.handler_name == "login"
    assert entry.confidence == "high"
    assert any(item.kind == "main" for item in graph.entries)


def test_laravel_route_and_direct_php(laravel_demo, tmp_path):
    graph = build_project(laravel_demo, tmp_path)
    entry = entry_by_route(graph, "GET /users/{id}")
    assert entry.framework == "laravel"
    assert entry.file == "routes/web.php"
    assert entry.handler_name == "UserController@show"
    php_files = [source for source in graph.files.values() if source.language == "php"]
    direct = [item for item in graph.entries if item.kind == "direct_php"]
    assert len(direct) == len(php_files)
    assert all(item.confidence == "low" for item in direct)
    assert any(item.route == "direct:legacy.php" for item in direct)


def test_spring_mapping_and_scheduled(spring_demo, tmp_path):
    graph = build_project(spring_demo, tmp_path)
    entry = entry_by_route(graph, "GET /api/users/{id}")
    assert entry.framework == "spring"
    assert entry.handler_name == "getUser"
    assert entry.confidence == "high"
    assert any(item.kind == "scheduled" and item.framework == "spring" for item in graph.entries)
    assert any(item.kind == "main" for item in graph.entries)


def test_go_net_http_and_main(go_demo, tmp_path):
    graph = build_project(go_demo, tmp_path)
    entry = entry_by_route(graph, "/run")
    assert entry.framework == "net-http"
    assert entry.handler_name == "handler"
    assert any(item.kind == "main" for item in graph.entries)
