from __future__ import annotations

from audit_tui.core.config import Config
from audit_tui.core.scanner import scan_project


def test_scanner_ignores_dirs_globs_and_oversize(tmp_path):
    project = tmp_path / "proj"
    (project / "src").mkdir(parents=True)
    (project / "node_modules" / "pkg").mkdir(parents=True)
    (project / "dist").mkdir()
    (project / "src" / "ok.js").write_text("function ok() { return 1; }\n")
    (project / "node_modules" / "pkg" / "bad.js").write_text("eval(x);\n")
    (project / "dist" / "bundle.js").write_text("eval(x);\n")
    (project / "app.min.js").write_text("function a(){}\n")
    (project / "big.js").write_text("x" * 1000)
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    config = Config(max_file_size=200, cache_dir=str(tmp_path / "cache"))
    result = scan_project(project, config)
    paths = set(result.files)
    assert "src/ok.js" in paths
    assert "node_modules/pkg/bad.js" not in paths
    assert "dist/bundle.js" not in paths
    assert result.files["app.min.js"].is_ignored
    assert "默认忽略模式" in result.files["app.min.js"].ignore_reason
    assert result.files["big.js"].is_ignored
    assert "大小上限" in result.files["big.js"].ignore_reason
    ok = result.files["src/ok.js"]
    assert not ok.is_ignored
    assert len(ok.sha256) == 64
    assert ok.size > 0
    assert ok.lines >= 1
    assert "express" in result.frameworks


def test_scanner_rejects_non_directory(tmp_path):
    file_path = tmp_path / "x.js"
    file_path.write_text("x")
    result = scan_project(file_path, Config(cache_dir=str(tmp_path / "cache")))
    assert result.files == {}
    assert result.errors
