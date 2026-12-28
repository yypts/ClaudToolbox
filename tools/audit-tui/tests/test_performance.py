from __future__ import annotations

import time

from audit_tui.core.config import Config
from audit_tui.core.project import ProjectBuilder


def test_200_js_files_under_30_seconds(tmp_path):
    project = tmp_path / "big"
    project.mkdir()
    for index in range(200):
        (project / f"mod_{index:03d}.js").write_text(
            f"function inner_{index}(x) {{ return x + 1; }}\n"
            f"function outer_{index}(x) {{ return inner_{index}(x); }}\n"
            f"module.exports = {{ outer_{index} }};\n"
        )
    (project / "package.json").write_text('{"dependencies": {"express": "4"}}')
    started = time.perf_counter()
    graph = ProjectBuilder(
        project,
        Config(cache_dir=str(tmp_path / "cache"), parse_mode="auto"),
        mode="auto",
    ).build()
    elapsed = time.perf_counter() - started
    assert graph.stats["files_analyzed"] == 200
    assert graph.stats["functions"] >= 400
    assert graph.stats["duration"] < 30.0
    assert elapsed < 30.0
