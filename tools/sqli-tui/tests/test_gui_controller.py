from __future__ import annotations

from pathlib import Path
import tempfile
import textwrap
import tkinter
import unittest

from sqli_tui.dialects import get_dialect
from sqli_tui.gui_controller import (
    SqliController,
    filter_functions,
    filter_metadata_queries,
    metadata_category_options,
)
from sqli_tui.metadata_presets import METADATA_CATEGORY_LABELS
from sqli_tui.placeholders import find_placeholders
from sqli_tui.quick_reference import REFERENCE_HEADERS, reference_rows
from sqli_tui.waf import WafDataError, build_custom_rule


class ControllerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.project = root / "project"
        self.user = root / "user"
        self.project.mkdir()
        self.user.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_controller(self, dialect: str = "mysql") -> SqliController:
        return SqliController(
            initial_dialect=dialect,
            project_dir=self.project,
            user_dir=self.user,
        )


class HelperTests(ControllerTestCase):
    def test_quick_reference_has_35_rows_and_highlights_current(self) -> None:
        dialect = get_dialect("mysql")
        rows = reference_rows(dialect)
        self.assertEqual(len(rows), 35)
        self.assertEqual(REFERENCE_HEADERS, ("维度", "方言", "写法"))
        current = [row for row in rows if row[3]]
        self.assertEqual(len(current), 7)
        for dimension, label, syntax, is_current in current:
            self.assertTrue(is_current)
            self.assertIn("MySQL", label)
            self.assertIn("（当前）", label)
            self.assertTrue(dimension)
            self.assertTrue(syntax)

    def test_metadata_and_function_filter_helpers(self) -> None:
        controller = self.make_controller()
        queries = controller.metadata_queries()
        self.assertEqual(len(queries), 10)
        options = metadata_category_options(queries)
        self.assertEqual(options[0], ("全部类别", "all"))
        self.assertIn(
            ("列 / 字段", "column"),
            options,
        )
        filtered = filter_metadata_queries(queries, "列注释", "all")
        self.assertEqual(len(filtered), 1)
        self.assertIn("列注释", filtered[0].title)
        filtered_by_category = filter_metadata_queries(
            queries, "", "version"
        )
        self.assertTrue(filtered_by_category)
        self.assertTrue(
            all(item.category == "version" for item in filtered_by_category)
        )
        self.assertEqual(
            METADATA_CATEGORY_LABELS["version"], "版本"
        )

        functions = controller.functions()
        matched = filter_functions(functions, "GROUP_CONCAT")
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].name, "GROUP_CONCAT")

    def test_gui_module_import_does_not_create_tk_root(self) -> None:
        before = tkinter._default_root
        import sqli_tui.gui as gui_module

        self.assertTrue(hasattr(gui_module, "SqliGuiApp"))
        self.assertIs(tkinter._default_root, before)


class ControllerBehaviourTests(ControllerTestCase):
    def test_initial_state_and_sidebar_data(self) -> None:
        controller = self.make_controller()
        self.assertEqual(controller.dialect.name, "mysql")
        self.assertTrue(controller.completion_enabled)
        self.assertIn("就绪", controller.initial_ready_message())
        self.assertGreater(len(controller.quick_injections()), 10)
        self.assertGreater(len(controller.functions()), 20)
        title = controller.function_title()
        self.assertIn("MySQL", title)
        self.assertIn("25", title)
        self.assertIn("当前方言 · MySQL", controller.reference_text())
        self.assertIn("没有检测到跨方言语法", controller.context_issue_text())
        self.assertIn("无加载警告", controller.preset_status_text())

    def test_completion_accept_and_mssql_sleep_rewrite(self) -> None:
        controller = self.make_controller()
        controller.handle_editor_change("sel", 3)
        candidates = controller.compute_candidates()
        self.assertIn("SELECT", [candidate.label for candidate in candidates])
        select_index = next(
            index
            for index, candidate in enumerate(candidates)
            if candidate.label == "SELECT"
        )
        controller.completion_highlight = select_index
        update = controller.accept_completion()
        self.assertIsNotNone(update)
        assert update is not None
        self.assertEqual(update.text, "SELECT")
        self.assertEqual(controller.text, "SELECT")

        self.assertTrue(controller.switch_dialect("mssql"))
        controller.handle_editor_change("sleep(", 6)
        self.assertTrue(controller.issues)
        self.assertIn(
            "WAITFOR DELAY '0:0:5'",
            controller.context_issue_text(),
        )
        self.assertIn("当前方言 MSSQL 不支持", controller.issues[0].message)
        candidates = controller.compute_candidates()
        self.assertTrue(candidates)
        self.assertEqual(candidates[0].kind, "conversion")
        self.assertEqual(candidates[0].insert, "WAITFOR DELAY '0:0:5'")
        self.assertFalse(
            any(candidate.label == "SLEEP" for candidate in candidates)
        )
        update = controller.accept_completion(0)
        assert update is not None
        self.assertEqual(update.text, "WAITFOR DELAY '0:0:5'")
        self.assertNotIn("SLEEP", controller.text.upper())

    def test_injection_function_placeholder_and_metadata_insert(self) -> None:
        controller = self.make_controller()
        controller.handle_editor_change("SELECT  FROM users", 7)
        update = controller.insert_injection("'")
        self.assertEqual(update.text, "SELECT ' FROM users")
        self.assertEqual(controller.text, "SELECT ' FROM users")

        result = controller.run_command("/clear")
        assert result.editor_update is not None
        self.assertEqual(result.editor_update.text, "")
        self.assertEqual(controller.text, "")

        preset = next(
            preset
            for preset in controller.functions()
            if preset.name == "GROUP_CONCAT"
        )
        update = controller.insert_function_preset(preset)
        self.assertEqual(
            update.text, "GROUP_CONCAT({expr} SEPARATOR {sep})"
        )
        self.assertEqual(update.selection, (13, 19))
        self.assertEqual(
            controller.text[update.selection[0]:update.selection[1]],
            "{expr}",
        )
        span = controller.advance_placeholder()
        assert span is not None
        self.assertEqual(span.name, "sep")
        self.assertEqual(
            controller.text[span.start:span.end], "{sep}"
        )

        metadata = next(
            item
            for item in controller.metadata_queries()
            if "获取指定表的列名" in item.title
        )
        clear_result = controller.run_command("/clear")
        assert clear_result.editor_update is not None
        self.assertEqual(clear_result.editor_update.text, "")
        update = controller.insert_metadata_query(metadata)
        self.assertEqual(update.text, metadata.query)
        self.assertIsNotNone(update.selection)
        assert update.selection is not None
        self.assertEqual(
            update.text[update.selection[0]:update.selection[1]],
            "{table}",
        )
        self.assertEqual(
            len(find_placeholders(update.text)), 1
        )

    def test_adapt_switch_dialect_and_commands(self) -> None:
        controller = self.make_controller()
        self.assertTrue(controller.switch_dialect("postgresql"))
        controller.handle_editor_change("' UNION SELECT @@version-- -", 26)
        self.assertTrue(controller.issues)
        self.assertIn("version()", controller.context_issue_text())
        update = controller.adapt_sql()
        assert update is not None
        self.assertEqual(update.text, "' UNION SELECT version()-- -")
        self.assertFalse(controller.issues)
        self.assertTrue(
            controller.run_command("/db sqlite").dialect_changed
        )
        self.assertEqual(controller.dialect.name, "sqlite")
        snippets = controller.quick_injections()
        self.assertIn("' UNION SELECT sqlite_version()-- -", snippets)
        self.assertNotIn("' UNION SELECT @@version-- -", snippets)
        self.assertEqual(controller.function_title(), "函数预设 · SQLite · 19 个")

        self.assertEqual(controller.run_command("/reference").action, "reference")
        self.assertEqual(controller.run_command("/metadata").action, "metadata")
        self.assertEqual(controller.run_command("/help").action, "help")
        unknown = controller.run_command("/bogus")
        self.assertIn("未知命令", unknown.feedback)
        not_command = controller.run_command("SELECT 1")
        self.assertIn("命令以 / 开头", not_command.feedback)
        self.assertIn("当前 SQLite", controller.run_command("/db").feedback)

        controller.run_command("/completion off")
        self.assertFalse(controller.completion_enabled)
        controller.run_command("/completion off")
        self.assertIn("已经是关闭", controller.feedback_message)
        controller.run_command("/completion on")
        self.assertTrue(controller.completion_enabled)

    def test_waf_transform_custom_rules_and_copy_feedback(self) -> None:
        controller = self.make_controller()
        source = "SELECT * FROM users WHERE id=1"
        controller.handle_editor_change(source, len(source))
        self.assertEqual(
            controller.waf_result_text,
            "SELECT/**/*/**/FROM/**/users/**/WHERE/**/id=1",
        )
        self.assertIn("空格 → /**/", controller.waf_result_title)

        self.assertTrue(
            controller.add_waf_custom_rule("users", "accounts")
        )
        self.assertIn("accounts", controller.waf_result_text)
        self.assertIn("自定义 1", controller.waf_result_title)
        self.assertEqual(controller.waf_custom_button_label(), "自定义规则 (1)…")
        self.assertFalse(
            controller.add_waf_custom_rule("(", "", is_regex=True)
        )
        self.assertIn("WAF 规则无效", controller.feedback_message)
        self.assertEqual(len(controller.waf_custom_rules), 1)

        self.assertTrue(controller.select_waf_profile("keyword_case"))
        self.assertEqual(
            controller.waf_result_text,
            "SeLeCt * FrOm accounts WhErE id=1",
        )
        self.assertEqual(controller.text, source)

        self.assertTrue(controller.remove_waf_custom_rule(0))
        self.assertEqual(
            controller.waf_result_text,
            "SeLeCt * FrOm users WhErE id=1",
        )
        self.assertEqual(controller.waf_custom_button_label(), "自定义规则…")

        ok, message = controller.mark_copy_result("abc", "SQL 输入")
        self.assertTrue(ok)
        self.assertIn("已复制 SQL 输入（3 字符）", message)
        ok, message = controller.mark_copy_result("", "WAF 结果")
        self.assertFalse(ok)
        self.assertIn("为空", message)

    def test_custom_project_user_presets_visible(self) -> None:
        (self.user / "presets.yaml").write_text(
            textwrap.dedent(
                """
                mysql:
                  "用户测试组":
                    - "' AND 321=321-- -"
                """
            ),
            encoding="utf-8",
        )
        (self.user / "functions.yaml").write_text(
            textwrap.dedent(
                """
                - name: "USER_UI_FN"
                  category: "hash"
                  dialect: "mysql"
                  signature: "USER_UI_FN(expr)"
                  template: "USER_UI_FN({expr})"
                  aliases: ["user_ui_fn"]
                  description: "用户界面测试函数"
                  injection_use: "界面加载验证"
                  equivalent:
                    postgresql: "MD5"
                """
            ),
            encoding="utf-8",
        )
        controller = self.make_controller()
        self.assertIn("' AND 321=321-- -", controller.quick_injections())
        self.assertIn(
            "USER_UI_FN",
            {preset.name for preset in controller.functions()},
        )
        candidates = controller.completion_engine.candidates(
            "USER_UI", 7, controller.dialect
        )
        self.assertIn(
            "USER_UI_FN", [candidate.label for candidate in candidates]
        )

    def test_waf_custom_rule_builder_error_type(self) -> None:
        with self.assertRaises(WafDataError):
            build_custom_rule("(", "", is_regex=True)


if __name__ == "__main__":
    unittest.main()
