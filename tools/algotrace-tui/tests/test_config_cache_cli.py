from __future__ import annotations

import json
import re
from pathlib import Path

import algotrace_tui.core.analysis as analysis_module
from algotrace_tui.core.analysis import Analyzer
from algotrace_tui.core.config import AppConfig
from algotrace_tui.core.rules import RuleStore
from algotrace_tui.main import main as cli_main


def test_config_yaml_paths_and_dirs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    cfg_path = home / "config.yaml"
    cfg_path.write_text(
        f"cache_dir: {tmp_path / 'cache-x'}\n"
        f"rules_dir: {tmp_path / 'rules-x'}\n"
        f"templates_dir: {tmp_path / 'templates-x'}\n"
        "use_cache: true\n",
        encoding="utf-8",
    )
    cfg = AppConfig.load(home=home)
    assert cfg.config_path == cfg_path
    assert cfg.cache_dir == tmp_path / "cache-x"
    assert cfg.rules_dir == tmp_path / "rules-x"
    assert cfg.templates_dir == tmp_path / "templates-x"
    assert cfg.use_cache is True
    # Relative paths are resolved under the configured home directory.
    (home / "config.yaml").write_text("cache_dir: relcache\nrules_dir: relrules\ntemplates_dir: reltemplates\n", encoding="utf-8")
    cfg2 = AppConfig.load(home=home)
    assert cfg2.cache_dir == home / "relcache"
    assert cfg2.rules_dir == home / "relrules"
    assert cfg2.templates_dir == home / "reltemplates"


def test_second_analysis_hits_cache_without_loading_binary(tmp_path, sample, monkeypatch):
    home = tmp_path / "home"
    cfg = AppConfig.load(home=home)
    path = sample("xor_loop_O0")
    first = Analyzer(config=cfg).analyze(path)
    assert not first.cache_hit
    assert (home / "cache").is_dir()
    cache_file = next((home / "cache").glob("*/analysis.json"))
    assert cache_file.is_file()

    def boom(*_args, **_kwargs):
        raise AssertionError("load_binary must not be called on a cache hit")

    monkeypatch.setattr(analysis_module, "load_binary", boom)
    second = Analyzer(config=cfg).analyze(path)
    assert second.cache_hit is True
    assert second.binary is not None and second.binary.sha256 == first.binary.sha256
    assert second.chains[0].detected_algorithm == "xor_single_byte"
    assert [s.direction for s in second.skeletons] == ["forward", "inverse", "solve"]
    assert "缓存命中" in second.logs[-1].message
    assert second.disassembly is None


def test_config_change_still_hits_cache_when_cache_key_unchanged(tmp_path, sample):
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text("use_cache: true\n", encoding="utf-8")
    path = sample("xor_loop_O0")
    first = Analyzer(config=AppConfig.load(home=home)).analyze(path)
    assert not first.cache_hit
    # Modify an unrelated config key/comment; the analysis cache key (hash +
    # rules fingerprint + analyzer version) is unchanged, so re-analysis hits.
    (home / "config.yaml").write_text("use_cache: true\n# user tweak\n", encoding="utf-8")
    second = Analyzer(config=AppConfig.load(home=home)).analyze(path)
    assert second.cache_hit is True


def test_rules_override_changes_fingerprint_and_invalidates_cache(tmp_path, sample):
    home = tmp_path / "home"
    cfg = AppConfig.load(home=home)
    path = sample("xor_loop_O0")
    first = Analyzer(config=cfg).analyze(path)
    assert not first.cache_hit
    rules_dir = home / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    # Override the fgets source rule: confidence and size argument change.
    (rules_dir / "sources.yaml").write_text(
        "sources:\n"
        "  - id: fgets\n"
        "    kind: fgets\n"
        "    symbols: [fgets, fgets_unlocked, __fgets_chk]\n"
        "    buffer_arg: 0\n"
        "    confidence: low\n",
        encoding="utf-8",
    )
    store = RuleStore(rules_dir)
    base = RuleStore()
    assert store.fingerprint != base.fingerprint
    overridden = next(r for r in store.rules.source_rules() if r["id"] == "fgets")
    assert overridden["confidence"] == "low"
    assert "size_arg" not in overridden
    second = Analyzer(config=cfg).analyze(path)
    assert second.cache_hit is False
    # The override removed size_arg: input size is now unknown.
    assert second.input_points[0].buffer_size is None
    assert second.input_points[0].confidence == "low"


def test_user_rule_can_add_new_source_symbol(tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "sources.yaml").write_text(
        "sources:\n"
        "  - id: my_reader\n"
        "    kind: read\n"
        "    symbols: [acme_read_secret]\n"
        "    buffer_arg: 1\n"
        "    size_arg: 2\n"
        "    confidence: medium\n",
        encoding="utf-8",
    )
    rules = RuleStore(rules_dir).rules
    assert any(r["id"] == "my_reader" for r in rules.source_rules())
    assert any("acme_read_secret" in r.get("symbols", []) for r in rules.source_rules())


def test_template_override_is_used_for_forward_skeleton(tmp_path, sample):
    home = tmp_path / "home"
    templates = tmp_path / "templates"
    templates.mkdir(parents=True)
    (templates / "xor_single.py.tmpl").write_text(
        "# USER_TEMPLATE_OVERRIDE\n"
        "# ${TITLE}\n"
        "def ${FUNC_NAME}(data: bytes) -> bytes:\n"
        "    return bytes(b ^ ${KEY_LITERAL} for b in data)\n",
        encoding="utf-8",
    )
    cfg_path = home / "config.yaml"
    home.mkdir(parents=True)
    cfg_path.write_text(f"templates_dir: {templates}\n", encoding="utf-8")
    result = Analyzer(config=AppConfig.load(home=home)).analyze(sample("xor_loop_O0"), force=True)
    fwd = result.skeleton(result.chains[0].id, "forward")
    assert fwd is not None
    assert "USER_TEMPLATE_OVERRIDE" in fwd.code
    assert "bytes(b ^ 0x5a for b in data)" in fwd.code


def test_cli_self_check_and_json(capsys, tmp_path, sample):
    rc = cli_main(["--check", "--home", str(tmp_path / "home"), "--no-cache"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[FAIL]" not in out
    assert "self-check" in out and "passed" in out
    rc = cli_main(["--json", "--no-cache", "--home", str(tmp_path / "home"), str(sample("xor_loop_O0"))])
    payload = capsys.readouterr().out
    assert rc == 0
    data = json.loads(payload)
    assert "disassembly" not in data
    assert data["chains"][0]["detected_algorithm"] == "xor_single_byte"
    assert data["chains"][0]["is_invertible"] == "yes"
    assert [s["direction"] for s in data["skeletons"]] == ["forward", "inverse", "solve"]
    assert data["binary"]["file_type"] == "elf"


def test_no_target_execution_or_network_constructs_in_package():
    root = Path(__file__).resolve().parents[1] / "algotrace_tui"
    forbidden = {
        "eval-call": re.compile(r"\beval\s*\("),
        "exec-call": re.compile(r"(?<!\.)\bexec\s*\("),
        "subprocess": re.compile(r"subprocess"),
        "shell-true": re.compile(r"shell\s*=\s*True"),
        "requests": re.compile(r"\brequests\."),
        "urllib-request": re.compile(r"urllib\.request"),
        "socket": re.compile(r"\bsocket\.socket"),
        "os-system": re.compile(r"os\.system"),
        "popen": re.compile(r"\bpopen\s*\("),
    }
    offenders: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.suffix not in {".py", ".yaml", ".tmpl", ".tcss", ".txt"} or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for name, pattern in forbidden.items():
            if pattern.search(text):
                offenders.append(f"{name}: {path.relative_to(root)}")
    assert offenders == []
