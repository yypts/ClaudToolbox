from __future__ import annotations

import json
from dataclasses import replace

import pytest
import yaml

from taint_tui.core.config import AppConfig, load_config
from taint_tui.core.rules import load_rules
from taint_tui.core.runner import analyze_file
from taint_tui.main import main
from tests.conftest import SAMPLES


def test_cache_miss_then_hit_and_config_invalidation(tmp_path):
    cfg = AppConfig(cache_dir=str(tmp_path / "cache"), rules_dir=str(tmp_path / "rules"), cache_enabled=True)
    o1 = analyze_file(str(SAMPLES / "system_arg"), cfg)
    assert o1.cache_hit is False
    assert o1.cache_path and (tmp_path / "cache" / o1.result.binary.sha256 / "analysis.json").is_file()
    assert any("缓存未命中" in line for line in o1.logs)
    ids1 = [p.id for p in o1.result.paths]

    o2 = analyze_file(str(SAMPLES / "system_arg"), cfg)
    assert o2.cache_hit is True
    assert [p.id for p in o2.result.paths] == ids1
    assert any("缓存命中" in line for line in o2.logs)
    assert o2.result.binary.path.endswith("system_arg")

    # An analysis-affecting config change must invalidate the cache key.
    cfg2 = replace(cfg, max_paths=1)
    o3 = analyze_file(str(SAMPLES / "system_arg"), cfg2)
    assert o3.cache_hit is False
    assert len(o3.result.paths) == 1
    assert any("路径数量达到上限" in w for w in o3.result.warnings)

    # No cache read/write with use_cache=False.
    before = (tmp_path / "cache" / o1.result.binary.sha256 / "analysis.json").read_text()
    o4 = analyze_file(str(SAMPLES / "system_arg"), cfg, use_cache=False)
    assert o4.cache_hit is False
    assert (tmp_path / "cache" / o1.result.binary.sha256 / "analysis.json").read_text() == before


def test_user_rule_override_is_merged(tmp_path):
    user_rules = tmp_path / "rules"
    user_rules.mkdir()
    (user_rules / "sources.yaml").write_text(
        yaml.safe_dump({"rules": {"gets": {"confidence": "medium", "notes": "user override"}}}, allow_unicode=True),
        encoding="utf-8",
    )
    rules = load_rules(user_rules)
    assert rules.user_overrides and str(user_rules / "sources.yaml") in rules.user_overrides[0]
    rule = rules.source_rule("gets")
    assert rule["kind"] == "gets" and rule["buffer_arg"] == 0
    assert rule["confidence"] == "medium" and rule["notes"] == "user override"
    cfg = AppConfig(cache_dir=str(tmp_path / "cache"), rules_dir=str(user_rules), cache_enabled=False)
    out = analyze_file(str(SAMPLES / "gets"), cfg)
    src = next(s for s in out.result.sources if s.kind == "gets")
    assert src.confidence == "medium"
    assert "user override" in src.notes


def test_config_yaml_roundtrip(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "max_propagation_depth": 77,
                "max_paths": 9,
                "max_rounds": 3,
                "angr_enabled": True,
                "angr_timeout": 12.5,
                "cache_dir": str(tmp_path / "c"),
                "rules_dir": str(tmp_path / "r"),
                "cache_enabled": False,
                "custom_future_option": "kept",
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.max_propagation_depth == 77
    assert cfg.max_paths == 9
    assert cfg.max_rounds == 3
    assert cfg.angr_enabled is True
    assert cfg.angr_timeout == 12.5
    assert cfg.cache_enabled is False
    assert cfg.extra == {"custom_future_option": "kept"}
    saved = tmp_path / "saved.yaml"
    cfg.save(saved)
    cfg2 = load_config(saved)
    assert cfg2.max_propagation_depth == 77 and cfg2.angr_enabled is True


def test_headless_cli_and_json_export(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("TAINT_TUI_HOME", str(tmp_path / "home"))
    out_json = tmp_path / "result.json"
    code = main(
        [
            "samples/system_arg" if not (SAMPLES / "system_arg").is_absolute() else str(SAMPLES / "system_arg"),
            "--headless",
            "--no-cache",
            "--config",
            str(tmp_path / "absent-config.yaml"),
            "--json",
            str(out_json),
        ]
    )
    assert code == 0
    captured = capsys.readouterr().out
    assert "static controllability analysis only" in captured
    assert "read(0, rbp-0x40, 0x100)" in captured
    assert "ret_overwrite" in captured
    assert "system_arg" in captured
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["binary"]["file_type"] == "elf"
    assert data["binary"]["arch"] == "x86_64"
    assert any(s["kind"] == "stdin_read" for s in data["sources"])
    assert any(k["kind"] == "system_arg" for k in data["sinks"])
    assert any(p["offset"] == 0x48 for p in data["paths"])


def test_headless_cli_rejects_missing_file(tmp_path, capsys):
    code = main([str(tmp_path / "nope"), "--headless"])
    assert code == 2
    assert "文件不存在" in capsys.readouterr().err
