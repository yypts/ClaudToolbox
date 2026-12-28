"""Non-display tests for the GUI controller and pure editor helpers."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from urllib.parse import quote

from ssti_tui.controller import SstiController
from ssti_tui.editor import (
    find_placeholders,
    insert_skeleton_text,
    navigate_placeholder,
)
from ssti_tui.registry import load_registry


ROOT = Path(__file__).resolve().parents[1]
EMPTY_USER = Path("/tmp/ssti-tui-no-user-config-tests")


def make_controller(**kwargs) -> SstiController:
    registry = load_registry(project_dir=ROOT, user_dir=EMPTY_USER)
    return SstiController(registry=registry, **kwargs)


class EditorHelperTests(unittest.TestCase):
    def test_placeholders_and_tab_navigation(self) -> None:
        text = "prefix ?{PARAM}={EXPR}"
        placeholders = find_placeholders(text)
        self.assertEqual([item.name for item in placeholders], ["PARAM", "EXPR"])
        new_text, sel_start, sel_end, order = insert_skeleton_text(
            "prefix ", 7, 7, "?{PARAM}={EXPR}", ("PARAM", "EXPR")
        )
        self.assertEqual(new_text, "prefix ?{PARAM}={EXPR}")
        self.assertEqual(order, ("PARAM", "EXPR"))
        self.assertEqual(new_text[sel_start:sel_end], "PARAM")
        nxt = navigate_placeholder(new_text, sel_start, order, 1)
        self.assertIsNotNone(nxt)
        self.assertEqual(new_text[nxt[0]:nxt[1]], "EXPR")
        prev = navigate_placeholder(new_text, nxt[0], order, -1)
        self.assertIsNotNone(prev)
        self.assertEqual(new_text[prev[0]:prev[1]], "PARAM")


class ControllerStateTests(unittest.TestCase):
    def test_initial_content_and_group_counts(self) -> None:
        controller = make_controller()
        self.assertEqual(controller.engine.id, "jinja2")
        self.assertEqual(controller.context.id, "raw")
        self.assertGreaterEqual(sum(len(items) for _, items in controller.transform_groups()), 50)
        self.assertGreaterEqual(sum(len(items) for _, items in controller.template_groups()), 25)
        self.assertGreaterEqual(sum(len(items) for _, items in controller.chain_groups()), 5)
        self.assertGreaterEqual(sum(len(items) for _, items in controller.strategy_groups()), 15)
        self.assertEqual(
            sum(len(items) for _, items in controller.assumption_groups()), 30
        )
        self.assertIn("引擎 Jinja2", controller.status_text)
        self.assertIn("上下文 原始/未指定", controller.status_text)

    def test_commands_engine_context_and_help(self) -> None:
        controller = make_controller()
        controller.execute_command("/engine freemarker")
        self.assertEqual(controller.engine.id, "freemarker")
        controller.execute_command("/context json")
        self.assertEqual(controller.context.id, "json")
        controller.execute_command("/engine does-not-exist")
        self.assertEqual(controller.engine.id, "freemarker")
        self.assertIn("未知引擎", controller.status_message)
        controller.execute_command("/help")
        self.assertIn("/engine", controller.status_message)
        controller.execute_command("no-slash")
        self.assertIn("命令需以 / 开头", controller.status_message)

    def test_preview_and_middle_step_removal(self) -> None:
        controller = make_controller()
        controller.input_changed("{{ request.__class__ }}")
        self.assertEqual(controller.current_variant, "{{ request.__class__ }}")
        for transform_id in ("bracket_access", "attr_filter", "string_concat"):
            self.assertTrue(controller.toggle_transform(transform_id))
        self.assertEqual(controller.pipeline.transform_ids, ["bracket_access", "attr_filter", "string_concat"])
        self.assertEqual(controller.current_variant, "{{ request|attr('__cl' + 'ass__') }}")
        preview = controller.preview_text
        self.assertLess(preview.index("[] 下标访问"), preview.index("|attr 过滤器占位"))
        self.assertLess(preview.index("|attr 过滤器占位"), preview.index("字符串拼接"))
        self.assertEqual([item.id for item in controller.applied_chain_items()], ["0", "1", "2"])
        self.assertTrue(controller.remove_step(1))
        self.assertEqual(controller.pipeline.transform_ids, ["bracket_access", "string_concat"])
        self.assertEqual(controller.current_variant, "{{ request['__cl' + 'ass__'] }}")
        self.assertNotIn("|attr", controller.current_variant)
        self.assertIn("重新计算", controller.status_message)

    def test_strategy_no_dot_applies_three_steps(self) -> None:
        controller = make_controller()
        controller.input_changed("{{ request.__class__ }}")
        self.assertTrue(controller.apply_strategy("no_dot"))
        self.assertEqual(controller.pipeline.transform_ids, ["bracket_access", "attr_filter", "string_concat"])
        self.assertEqual(controller.active_strategy.id, "no_dot")
        self.assertEqual(controller.current_variant, "{{ request|attr('__cl' + 'ass__') }}")
        preview = controller.preview_text
        self.assertLess(preview.index("[] 下标访问"), preview.index("|attr 过滤器占位"))
        self.assertLess(preview.index("|attr 过滤器占位"), preview.index("字符串拼接"))

    def test_template_insert_preserves_prefix_and_placeholder_tab_order(self) -> None:
        controller = make_controller()
        controller.input_changed("prefix ")
        self.assertTrue(controller.insert_template("param-query", 7, 7))
        self.assertEqual(controller.input_text, "prefix ?{PARAM}={EXPR}")
        sel_start, sel_end = controller.selection
        self.assertEqual(controller.input_text[sel_start:sel_end], "PARAM")
        nxt = controller.navigate_placeholders(sel_start, 1)
        self.assertIsNotNone(nxt)
        self.assertEqual(controller.input_text[nxt[0]:nxt[1]], "EXPR")
        prev = controller.navigate_placeholders(nxt[0], -1)
        self.assertIsNotNone(prev)
        self.assertEqual(controller.input_text[prev[0]:prev[1]], "PARAM")
        self.assertEqual(controller.placeholder_order, ())
        self.assertIn("已插入模板", controller.status_message)

    def test_freemarker_chain_insert_keeps_placeholder(self) -> None:
        controller = make_controller()
        self.assertTrue(controller.switch_engine("freemarker"))
        self.assertTrue(controller.insert_chain("freemarker-new-execute", 0, 0))
        self.assertIn('?new()("{CMD}")', controller.input_text)
        sel_start, sel_end = controller.selection
        self.assertEqual(controller.input_text[sel_start:sel_end], "CMD")
        self.assertIn("?new 是核心向量", controller.chain_detail_text)
        self.assertIn("Configuration.setNewBuiltinClassResolver", controller.chain_detail_text)
        self.assertIn("{CMD}", controller.current_variant)
        self.assertNotIn('?new()("id")', controller.current_variant)

    def test_context_json_url_and_param_mode(self) -> None:
        controller = make_controller()
        controller.input_changed("{{7*7}}")
        self.assertTrue(controller.switch_context("json"))
        self.assertEqual(json.loads(controller.current_variant)["key"], "{{7*7}}")
        self.assertIn("JSON 值包装", controller.preview_text)
        self.assertTrue(controller.switch_context("url_param"))
        self.assertEqual(controller.current_variant, "?name=" + quote("{{7*7}}", safe=""))
        self.assertIn("URL 参数包装", controller.preview_text)
        controller.set_param_mode(True)
        self.assertIn("参数模式：开启", controller.preview_text)
        self.assertIn("参数形态", controller.preview_text)
        for shape in ("json body", "form", "header"):
            self.assertIn(shape, controller.preview_text)
        self.assertIn("参数模式 开", controller.status_text)

    def test_engine_switch_warning_and_delimiter_replace(self) -> None:
        controller = make_controller()
        controller.input_changed("?name={{7*7}}")
        self.assertTrue(controller.switch_engine("freemarker"))
        self.assertIn("当前引擎常见语法为 ${...}", controller.inline_warning)
        self.assertIn("当前引擎常见语法为 ${...}", controller.status_text)
        self.assertTrue(controller.replace_available)
        self.assertTrue(controller.replace_with_equivalent())
        self.assertEqual(controller.input_text, "?name=${7*7}")
        self.assertEqual(controller.current_variant, "?name=${7*7}")
        self.assertEqual(
            controller.inline_status, "语法检查：未发现其他引擎的专有分隔符。"
        )
        self.assertFalse(controller.replace_available)

    def test_engine_switch_rebuilds_recommendations_and_completion(self) -> None:
        controller = make_controller()
        controller.input_changed("{{7*7}}")
        self.assertTrue(controller.switch_engine("freemarker"))
        info = controller.completion_for("{{", 2)
        self.assertIsNotNone(info)
        inserts = [candidate.insert for candidate in info.candidates]
        self.assertTrue(any(item.startswith("${") or item.startswith("<#") for item in inserts))
        self.assertFalse(any(item == "{{7*7}}" for item in inserts))

    def test_assumption_recommendations_and_conflict(self) -> None:
        controller = make_controller()
        controller.input_changed("{{'a'}}")
        self.assertTrue(controller.toggle_assumption("all_quotes_filtered", True))
        transform_recs, _chain_recs, _conflicts = controller.recommendations()
        infos = "\n".join(f"{rec.name} [{rec.id}] {rec.reason}" for rec in transform_recs)
        self.assertIn("string_concat", infos)
        self.assertTrue(any(needle in infos for needle in ("unicode_escape", "url_encode", "base64_placeholder")))
        self.assertTrue(any(needle in infos for needle in ("filter_wrap", "filter_block_placeholder")))
        self.assertTrue(controller.toggle_transform("quote_split"))
        self.assertTrue(
            any("引号均被过滤" in message and "引号拆分" in message for message in controller.active_conflicts)
        )
        self.assertIn("冲突", controller.status_text)
        self.assertTrue(controller.toggle_assumption("all_quotes_filtered", False))
        self.assertEqual(controller.active_conflicts, [])

    def test_underscore_filter_recommends_twig_chains(self) -> None:
        controller = make_controller()
        self.assertTrue(controller.switch_engine("twig"))
        self.assertTrue(controller.toggle_assumption("underscore_filtered", True))
        _transform_recs, chain_recs, _conflicts = controller.recommendations()
        joined = "\n".join(f"{rec.id} {rec.name} {rec.note}" for rec in chain_recs)
        self.assertIn("twig-filter-system", joined)
        self.assertIn("twig-map-system", joined)
        self.assertIn("需 filter/map 未被沙箱禁止", joined)
        self.assertIn("Twig", joined)
        self.assertTrue(controller.insert_chain("twig-filter-system", 0, 0))
        self.assertIn("{CMD}", controller.input_text)
        sel_start, sel_end = controller.selection
        self.assertEqual(controller.input_text[sel_start:sel_end], "CMD")

    def test_completion_trigger_accept_and_filter_placeholder(self) -> None:
        controller = make_controller()
        info = controller.completion_for("{{", 2)
        self.assertIsNotNone(info)
        self.assertTrue(any(c.insert == "{{7*7}}" for c in info.candidates))
        self.assertTrue(any(c.kind == "关键字" for c in info.candidates))
        index = next(i for i, c in enumerate(info.candidates) if c.insert == "{{7*7}}")
        accepted = controller.accept_completion(index, "{{", 2)
        self.assertIsNotNone(accepted)
        new_text, sel_start, sel_end, _order = accepted
        self.assertEqual(new_text, "{{7*7}}")
        self.assertEqual(controller.input_text, "{{7*7}}")
        self.assertEqual(controller.current_variant, "{{7*7}}")

        controller.input_changed("{{ ")
        info = controller.completion_for("{{ ", 3)
        self.assertIsNotNone(info)
        index = next(
            i for i, c in enumerate(info.candidates)
            if "upper" in (c.label + c.insert).lower()
        )
        accepted = controller.accept_completion(index, "{{ ", 3)
        self.assertIsNotNone(accepted)
        new_text, sel_start, sel_end, _order = accepted
        self.assertIn("upper", new_text)
        self.assertIn("{EXPR}", new_text)
        self.assertEqual(new_text[sel_start:sel_end], "EXPR")

    def test_copy_and_clear_command(self) -> None:
        controller = make_controller()
        controller.input_changed("{{7*7}}")
        self.assertEqual(controller.prepare_copy(), "{{7*7}}")
        self.assertIn("已复制当前变体", controller.status_message)
        self.assertIn("已复制", controller.status_text)
        before_revision = controller.input_revision
        result = controller.execute_command("/clear")
        self.assertTrue(result.input_changed)
        self.assertGreater(controller.input_revision, before_revision)
        self.assertEqual(controller.input_text, "")
        self.assertEqual(controller.current_variant, "")
        self.assertIsNone(controller.prepare_copy())
        self.assertIn("没有可复制", controller.status_message)

    def test_reference_helpers_and_chain_compare(self) -> None:
        controller = make_controller()
        text = controller.format_chain_compare("jinja2-attr-bypass")
        self.assertIn("类别", text)
        self.assertIn("骨架", text)
        self.assertTrue(controller.compare_chain_options())
        different = controller.compare_warning("jinja2-attr-bypass", "jinja2-file-read")
        self.assertIn("类别不同", different)
        same = controller.compare_warning("jinja2-attr-bypass", "jinja2-attr-bypass")
        self.assertIn("同一条链", same)
        missing = controller.compare_warning("none", "jinja2-attr-bypass")
        self.assertIn("请选择两条对象链", missing)

    def test_global_and_chain_search_filters(self) -> None:
        controller = make_controller()
        all_transforms = sum(len(items) for _, items in controller.transform_groups())
        controller.set_search_query("filter")
        filtered = [
            item
            for _, items in controller.transform_groups()
            for item in items
        ]
        self.assertTrue(filtered)
        self.assertLess(len(filtered), all_transforms)
        self.assertTrue(
            any(
                "filter" in item.title.lower() or "filter" in item.tooltip.lower()
                for item in filtered
            )
        )
        controller.set_search_query("")
        controller.set_chain_engine_filter("all")
        controller.set_chain_category("rce")
        controller.set_chain_query("jinja")
        chains = controller.visible_chains()
        self.assertTrue(chains)
        self.assertTrue(all(chain.category == "rce" for chain in chains))
        controller.clear_chain_filters()
        self.assertEqual(controller.chain_engine_filter, "current")
        self.assertEqual(controller.chain_category, "")
        self.assertEqual(controller.chain_query, "")


class GuiImportSafetyTests(unittest.TestCase):
    def test_gui_modules_import_without_tk_root(self) -> None:
        import tkinter

        import ssti_tui.app as app_module
        import ssti_tui.dialogs as dialogs_module
        import ssti_tui.gui_utils as gui_utils_module

        self.assertTrue(hasattr(app_module, "SstiApp"))
        self.assertTrue(hasattr(dialogs_module, "ReferenceDialog"))
        self.assertTrue(hasattr(dialogs_module, "ChainCompareDialog"))
        self.assertTrue(hasattr(gui_utils_module, "copy_to_clipboard"))
        self.assertIsNone(tkinter._default_root)


if __name__ == "__main__":
    unittest.main()
