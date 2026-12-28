from __future__ import annotations

import textwrap
from pathlib import Path

from bash_evasiv_tui.obfuscators.yaml_extension import load_yaml_obfuscators
from bash_evasiv_tui.recommender import Recommender
from bash_evasiv_tui.registry import Registry

EXAMPLE_FILE = Path(__file__).resolve().parents[1] / "examples" / "obfuscators.yaml"


def test_repository_example_yaml_loads(registry: Registry) -> None:
    loaded, warnings = load_yaml_obfuscators(EXAMPLE_FILE)
    assert warnings == []
    assert {item.id for item in loaded} == {"custom_b64x2_loader", "custom_quoted_bash_c"}
    custom = next(item for item in loaded if item.id == "custom_b64x2_loader")
    output = custom.obfuscate("cat /etc/passwd")
    assert output.startswith("echo ") and "| base64 -d | base64 -d | bash" in output
    import base64

    payload = output.removeprefix("echo ").split(" | ", 1)[0]
    once = base64.b64decode(payload)
    assert base64.b64decode(once).decode() == "cat /etc/passwd"
    assert custom.example  # auto-computed by the loader


def test_custom_home_yaml_is_loaded_on_restart(tmp_path: Path, monkeypatch) -> None:
    config_dir = tmp_path / ".bash-evasiv-tui"
    config_dir.mkdir()
    (config_dir / "obfuscators.yaml").write_text(
        textwrap.dedent(
            """
            version: 1
            obfuscators:
              - id: custom_test_loader
                name: "自定义测试加载器"
                category: "编码类"
                description: "Base64 base loader loaded from HOME."
                principle: "用于验收的用户扩展。"
                shell_compatibility: [bash, sh, dash, zsh]
                applicable_when: [keyword_blacklist, command_blacklist, regex_waf]
                requires: [echo, base64, bash]
                risk_note: "示例扩展。"
                kind: wrap
                template: "echo {b64} | base64 -d | bash"
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(tmp_path))

    # A "restart" is a fresh Registry load; the user config is read from HOME.
    registry = Registry.load()
    assert registry.load_warnings == []
    instance = registry.get("custom_test_loader")
    assert instance is not None
    assert instance.category == "编码类"
    assert instance.id in {item.id for item in registry.by_category["编码类"]}
    assert instance.id in {item.id for item in registry.by_filter["keyword_blacklist"]}

    # It is visible to the recommender and can be one-click applied there, and
    # it has a callable extension transformation.
    rec = Recommender(registry).recommend(
        ["keyword_blacklist"], "bash", "cat /etc/passwd"
    )
    ids = [item.technique_id for item in rec.items]
    assert "custom_test_loader" in ids
    assert "base64 -d" in instance.obfuscate("cat /etc/passwd")
    assert "自定义测试加载器" in registry.quick_reference_text()


def test_invalid_yaml_entries_are_skipped_with_warnings(tmp_path: Path) -> None:
    path = tmp_path / "obfuscators.yaml"
    path.write_text(
        textwrap.dedent(
            """
            obfuscators:
              - id: good_one
                name: Good
                category: "编码类"
                description: Good entry.
                shell_compatibility: [bash]
                applicable_when: [keyword_blacklist]
                template: "echo {b64} | base64 -d | bash"
                kind: wrap
              - id: bad_unknown_filter
                name: Bad filter
                category: "编码类"
                description: Bad.
                shell_compatibility: [bash]
                applicable_when: [not_a_filter]
                template: "echo {b64} | base64 -d | bash"
              - id: bad_template
                name: Bad template
                category: "编码类"
                description: Bad.
                shell_compatibility: [bash]
                applicable_when: []
                template: "echo {definitely_unknown}"
              - id: bad_kind
                name: Bad kind
                category: "编码类"
                description: Bad.
                shell_compatibility: [bash]
                applicable_when: []
                kind: python
                template: "echo {b64}"
              - id: good_one
                name: Duplicate
                category: "编码类"
                description: Duplicate.
                shell_compatibility: [bash]
                applicable_when: []
                template: "echo {b64}"
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )
    loaded, warnings = load_yaml_obfuscators(path)
    assert [item.id for item in loaded] == ["good_one"]
    assert len(warnings) == 4
    assert any("未知过滤器" in warning for warning in warnings)
    assert any("未知模板字段" in warning for warning in warnings)
    assert any("仅支持 kind: wrap" in warning for warning in warnings)
    assert any("重复 id" in warning for warning in warnings)


def test_malformed_yaml_and_builtin_id_collision(tmp_path: Path) -> None:
    path = tmp_path / "obfuscators.yaml"
    path.write_text("obfuscators: [unterminated\n", encoding="utf-8")
    registry = Registry.load(user_path=path)
    assert registry.load_warnings
    assert len(registry.obfuscators) >= 48

    path.write_text(
        textwrap.dedent(
            """
            obfuscators:
              - id: b64_basic
                name: Collision
                category: "编码类"
                description: Collision with a built-in.
                shell_compatibility: [bash]
                applicable_when: []
                template: "echo {b64}"
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )
    registry = Registry.load(user_path=path)
    assert any("冲突" in warning for warning in registry.load_warnings)
    assert registry.get("b64_basic").name == "Base64"


def test_empty_or_missing_yaml_is_harmless(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    registry = Registry.load(user_path=missing)
    assert registry.load_warnings == []

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    loaded, warnings = load_yaml_obfuscators(empty)
    assert loaded == []
    assert warnings == []
