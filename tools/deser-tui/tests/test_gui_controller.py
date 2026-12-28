"""Headless tests for the UI-independent DeserController."""
from __future__ import annotations

from deser_tui.controller import DeserController, kind_choices
from deser_tui.core.knowledge import KnowledgeBase
from deser_tui.core.templates import TemplateStore
from deser_tui.gui import DeserGuiApp  # import must not create a Tk root


def test_initial_state_generates_php_graph():
    ctrl = DeserController()
    assert ctrl.current_format == "php"
    assert ctrl.result is not None
    assert "状态" in ctrl.status_text()
    assert "生成" in ctrl.output_status_text()
    assert ctrl.magic_text and ctrl.filters_text
    assert ctrl.graph_rows()
    assert any(tuple(row[0]) == ("root",) for row in ctrl.graph_rows())


def test_templates_load_for_each_format():
    store = TemplateStore()
    assert store.templates
    ctrl = DeserController(store, KnowledgeBase())
    for fmt in ("php", "java", "pickle", "ruby", "dotnet", "yaml"):
        templates = ctrl.templates_for(fmt)
        assert templates
        assert ctrl.load_template(templates[0])
        assert ctrl.current_format == fmt
        assert ctrl.graph.blocks
        assert ctrl.graph_rows()
        views = ctrl.output_views()
        assert "text" in views and "b64" in views


def test_block_and_property_mutations():
    ctrl = DeserController()
    ctrl.graphs["php"].blocks.clear()
    ctrl.graphs["php"].root_id = ""
    ctrl.select_default()
    block_id = ctrl.add_block("Demo\\Evil")
    assert block_id is not None
    assert ctrl.graph.root_id == block_id
    assert ctrl.add_block("Demo\\Evil", block_id) is None
    ctrl.select_block(block_id)
    assert ctrl.add_property(block_id)
    assert ctrl.selection[0] == "property"
    values = ctrl.property_form_values()
    assert values["name"] == "prop1"
    assert ctrl.update_property(name="cmd", vt="string", value_text="id")
    assert ctrl.selected_block().properties[0].value.value == "id"
    assert not ctrl.update_property(name="bad", vt="int", value_text="notint")
    assert "整数无效" in ctrl.feedback
    assert ctrl.update_property(name="arr", vt="array", value_text='[1, "x"]')
    assert ctrl.selected_block().properties[0].value.value == [1, "x"]

    # Add a second block, reference it, duplicate, rename, delete.
    other = ctrl.add_block("Demo\\Other")
    assert other
    ctrl.select_property(block_id, 0)
    assert ctrl.update_property(name="ref", vt="object_ref", value_text=other)
    assert ctrl.selected_block().properties[0].value.value == other
    ctrl.select_block(other)
    dup = ctrl.duplicate_block(other)
    assert dup and ctrl.graph.block(dup) is not None
    assert ctrl.rename_block(dup, "renamed")
    assert ctrl.graph.block("renamed") is not None
    assert ctrl.delete_block("renamed")
    assert ctrl.graph.block("renamed") is None


def test_block_form_roundtrip_and_validation():
    ctrl = DeserController()
    for template in ctrl.templates_for("java")[:1]:
        ctrl.load_template(template)
    block = ctrl.selected_block()
    assert block is not None
    values = ctrl.block_form_values()
    assert "uid" in values and "super_class" in values
    assert ctrl.update_block(
        new_id=block.id,
        class_name=block.class_name,
        uid=values["uid"],
        super_class=values["super_class"],
    )
    assert not ctrl.update_block(new_id="bad id!", class_name="X", uid="", super_class="")
    assert "块 ID" in ctrl.feedback


def test_import_export_and_output_views(tmp_path):
    ctrl = DeserController()
    assert ctrl.import_graph("php", 'O:8:"stdClass":1:{s:1:"a";s:1:"b";}', False)
    assert ctrl.current_format == "php"
    assert ctrl.graph.blocks
    assert ctrl.result is not None and ctrl.result.valid
    target = tmp_path / "out" / "payload.bin"
    assert ctrl.export_to(str(target))
    assert target.is_file()
    assert ctrl.last_export == str(target.resolve())
    assert ctrl.clipboard_text("b64") == ctrl.result.base64
    assert ctrl.clipboard_text("hex") == ctrl.result.hex_preview
    assert ctrl.clipboard_text("text")
    assert not ctrl.export_to("")
    assert not ctrl.import_graph("php", "", False)


def test_kind_choices_and_sheet():
    assert any(vt == "object_ref" for vt, _label in kind_choices())
    assert DeserGuiApp is not None
