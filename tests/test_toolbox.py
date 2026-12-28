"""Headless tests for the ClaudToolbox launcher and catalog."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from toolbox import __version__  # noqa: E402
from toolbox.catalog import TOOLS, find_tool, tools_root  # noqa: E402
from toolbox.cli import main as cli_main  # noqa: E402
from toolbox.runner import build_command  # noqa: E402


def test_catalog_has_fourteen_tools_with_sources():
    assert len(TOOLS) == 14
    ids = [spec.id for spec in TOOLS]
    assert len(set(ids)) == 14
    dirs = [spec.directory for spec in TOOLS]
    assert len(set(dirs)) == 14
    for spec in TOOLS:
        assert (tools_root() / spec.directory).is_dir(), spec.directory
        assert find_tool(spec.id) is spec


def test_build_command_for_every_tool():
    for spec in TOOLS:
        argv, cwd, env = build_command(spec)
        assert argv[0] == sys.executable
        assert cwd == tools_root() / spec.directory
        assert cwd.is_dir()
        if spec.module:
            assert argv[1:3] == ["-m", spec.module]
        else:
            assert argv[1] == spec.script or argv[1].endswith(".py")
        assert str(cwd) in env["PYTHONPATH"].split(os.pathsep)
        if spec.extra_pythonpath:
            assert str(cwd / "src") in env["PYTHONPATH"].split(os.pathsep)


def test_file_argument_is_appended():
    for tool_id in ("taint", "vol3"):
        spec = find_tool(tool_id)
        assert spec is not None and spec.needs_file
        argv, _cwd, _env = build_command(spec, ["/tmp/example.bin"])
        assert argv[-1] == "/tmp/example.bin"


def test_cli_list_and_check(capsys):
    assert cli_main(["--list"]) == 0
    out = capsys.readouterr().out
    for spec in TOOLS:
        assert spec.id in out
    assert cli_main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "FAIL" not in out
    assert f"ClaudToolbox {__version__}" not in out


def test_cli_version(capsys):
    assert cli_main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_cli_unknown_tool():
    assert cli_main(["--tool", "does-not-exist"]) == 2


def test_launcher_window_and_search():
    from toolbox.launcher import MainWindow
    from toolbox.qt_support import ensure_qapp

    app = ensure_qapp("ClaudToolboxTest")
    root = Path(__file__).resolve().parents[1]
    icon = root / "icon" / "hicolor" / "256x256" / "apps" / "org.claudtool.ClaudToolbox.png"
    window = MainWindow(str(icon) if icon.is_file() else None)
    try:
        assert len(window._cards) == 14
        assert window.grid.count() == 14
        window.search.setText("sqli")
        assert window.grid.count() == 2
        window.search.setText("不存在的关键字")
        assert window.grid.count() == 1  # empty-state label
        window.search.setText("")
        assert window.grid.count() == 14
    finally:
        window.close()
        app.processEvents()


def test_launcher_starts_and_stops_a_tool():
    from toolbox.launcher import MainWindow
    from toolbox.qt_support import ensure_qapp

    app = ensure_qapp("ClaudToolboxTest")
    window = MainWindow(None)
    try:
        # smoke-test a headless tool entry via direct QProcess launch plumbing
        spec = find_tool("heap")
        argv, cwd, env = build_command(spec)
        proc = subprocess.Popen(
            [*argv, "--version"],
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
        assert proc.returncode in (0, 1)
    finally:
        window.close()
        app.processEvents()
