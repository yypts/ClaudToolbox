from __future__ import annotations

import time
from pathlib import Path

from audit_tui.core.config import Config
from audit_tui.core.model import EntryPoint, ProjectGraph
from audit_tui.core.project import ProjectBuilder

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def config_for(tmp_path: Path, **overrides) -> Config:
    values = {"cache_dir": str(tmp_path / "cache"), "parse_mode": "auto"}
    values.update(overrides)
    return Config(**values)


def build_project(root: str | Path, tmp_path: Path, mode: str = "auto", **overrides) -> ProjectGraph:
    return ProjectBuilder(root, config_for(tmp_path, **overrides), mode=mode).build()


def entry_by_route(graph: ProjectGraph, route: str, kind: str = "http_route") -> EntryPoint:
    for entry in graph.entries:
        if entry.route == route and entry.kind == kind:
            return entry
    matches = [entry.route for entry in graph.entries if entry.kind == kind]
    raise AssertionError(f"entry {route!r} ({kind}) not found; got {matches}")


def function_named(graph: ProjectGraph, name: str):
    matches = [function for function in graph.functions.values() if function.name == name]
    if not matches:
        raise AssertionError(f"function {name!r} not found")
    return matches[0]


async def wait_for_scan(app, pilot, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        await pilot.pause(0.05)
        if not getattr(app, "_scan_in_progress", False) and (
            getattr(app, "project", None) is not None or getattr(app, "_last_error", "")
        ):
            return
    raise AssertionError("scan did not finish before timeout")
