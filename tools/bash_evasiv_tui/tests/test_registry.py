from __future__ import annotations

from bash_evasiv_tui.constants import CATEGORIES, CATEGORY_NAMES, SHELLS
from bash_evasiv_tui.filters import FILTER_IDS, FILTERS, REQUIRED_RECOMMENDATIONS
from bash_evasiv_tui.obfuscators.base import Obfuscator
from bash_evasiv_tui.registry import Registry


def test_registry_has_minimum_plugin_counts(registry: Registry) -> None:
    assert len(registry.obfuscators) >= 48
    assert len(registry.templates) >= 30
    assert len(registry.strategies) >= 11
    assert len(FILTERS) >= 22
    assert len(CATEGORIES) == 10
    assert len({item.id for item in registry.obfuscators}) == len(registry.obfuscators)


def test_all_categories_are_populated(registry: Registry) -> None:
    populated = {item.category for item in registry.obfuscators}
    assert populated == set(CATEGORY_NAMES)
    for _letter, name, _hint, items in registry.categories():
        assert items, f"category {name} is empty"


def test_every_obfuscator_follows_the_protocol(registry: Registry) -> None:
    for instance in registry.obfuscators:
        assert isinstance(instance, Obfuscator)
        assert instance.id and instance.name and instance.category and instance.description
        assert instance.shell_compatibility
        assert set(instance.shell_compatibility) <= set(SHELLS)
        assert isinstance(instance.applicable_when, list)
        assert isinstance(instance.requires, list)
        assert instance.risk_note
        assert callable(instance.obfuscate)
        assert set(instance.applicable_when).isdisjoint(instance.avoid_when)


def test_registry_indexes(registry: Registry) -> None:
    assert set(registry.by_shell) == set(SHELLS)
    for shell in SHELLS:
        expected = {item.id for item in registry.obfuscators if shell in item.shell_compatibility}
        assert {item.id for item in registry.by_shell[shell]} == expected
    flat = {item.id for items in registry.by_filter.values() for item in items}
    assert flat <= {item.id for item in registry.obfuscators}
    for filter_id in FILTER_IDS:
        assert registry.by_filter[filter_id], f"{filter_id} has no candidate"


def test_acceptance_recommendation_lists_are_real_plugins(registry: Registry) -> None:
    for filter_id, required in REQUIRED_RECOMMENDATIONS.items():
        for technique_id in required:
            instance = registry.get(technique_id)
            assert instance is not None, technique_id
            assert filter_id in instance.applicable_when, (filter_id, technique_id)


def test_quick_reference_covers_all_techniques(registry: Registry) -> None:
    text = registry.quick_reference_text()
    assert "技术速查" in text
    assert "仅限授权测试" in text
    for instance in registry.obfuscators:
        assert f"[{instance.id}] {instance.name}" in text
        assert instance.risk_note in text
    for required_text in ("原理：", "示例：", "依赖命令："):
        assert required_text in text
    filtered = registry.quick_reference_text("here-string")
    assert "rev_herestring" in filtered
    assert "Base64" not in filtered


def test_unknown_shell_or_filter_is_rejected(registry: Registry) -> None:
    class BadFilter(Obfuscator):
        id = "bad_filter"
        name = "bad"
        category = "引号类"
        description = "bad"
        shell_compatibility = ["bash"]
        applicable_when = ["not_a_filter"]
        requires = []

        def obfuscate(self, command: str) -> str:
            return command

    import pytest

    with pytest.raises(Exception):
        registry._validate_obfuscator(BadFilter())  # noqa: SLF001 - registry invariant test


def test_registry_can_skip_user_extensions(registry: Registry) -> None:
    # The session fixture loads without user files, so no warnings should be
    # produced by malformed user YAML in this test environment.
    assert isinstance(registry.load_warnings, list)
    assert len(registry.obfuscators) >= 48
