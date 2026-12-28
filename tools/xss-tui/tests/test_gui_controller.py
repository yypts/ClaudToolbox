from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from xss_tui.gui_controller import GuiController
from xss_tui.registry import load_registry


class GuiControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        cls.project = root / "project"
        cls.user = root / "user"
        cls.project.mkdir()
        cls.user.mkdir()
        cls.registry = load_registry(project_dir=cls.project, user_dir=cls.user)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def make_controller(self) -> GuiController:
        return GuiController(self.registry)

    def test_context_browser_param_and_equivalent(self) -> None:
        controller = self.make_controller()
        self.assertEqual(controller.context.id, "html_text")
        self.assertEqual(controller.browser.id, "chrome")
        self.assertTrue(controller.switch_context("html_attr_double"))
        self.assertEqual(controller.context.id, "html_attr_double")
        self.assertIn("已切换", controller.feedback_message)
        self.assertTrue(controller.switch_browser("firefox"))
        self.assertIn("Firefox", controller.browser.brief_difference(controller.baseline_browser))
        self.assertFalse(controller.switch_browser("firefox"))
        self.assertTrue(controller.set_param_mode("query"))
        self.assertEqual(controller.parameter_mode, "query")
        controller.set_param_name("  search ")
        self.assertEqual(controller.param_name, "search")
        controller.set_param_name("")
        self.assertEqual(controller.param_name, "q")
        self.assertEqual(controller.set_length_limit("120"), 120)
        self.assertEqual(controller.set_length_limit("abc"), 0)

        controller.switch_context("html_text")
        action, payload = controller.context_equivalent("javascript:alert(1)")
        self.assertEqual(action, "replace")
        self.assertIn("<a href=", payload)
        controller.switch_context("html_attr_double")
        action, payload = controller.context_equivalent("<script>alert(1)</script>")
        self.assertEqual(action, "replace")
        self.assertTrue(payload.startswith('">'))

    def test_transforms_filters_strategy_and_refresh(self) -> None:
        controller = self.make_controller()
        controller.set_raw_text("<script>alert(1)</script>")
        controller.add_transform("enc_html_decimal")
        self.assertEqual(controller.selected_techniques, ["enc_html_decimal"])
        self.assertFalse(controller.add_transform("enc_html_decimal"))
        build, recommendation = controller.refresh()
        self.assertEqual(
            build.preview, "&#60;script&#62;alert(1)&#60;/script&#62;"
        )
        self.assertEqual(len(build.pipeline.steps), 1)
        self.assertIsNotNone(recommendation)

        self.assertTrue(controller.set_filter("filter_space", True))
        self.assertIn("filter_space", controller.active_filter_ids())
        self.assertEqual(controller.active_filter_count(), 1)
        controller.refresh()
        self.assertTrue(controller.recommendation_result.items)

        self.assertTrue(controller.remove_transform_index(0))
        self.assertEqual(controller.selected_techniques, [])
        self.assertTrue(controller.set_selected_transforms(["tag_self_closing", "enc_space_slash"]))
        self.assertEqual(
            controller.selected_techniques, ["tag_self_closing", "enc_space_slash"]
        )
        self.assertTrue(controller.clear_selected_transforms())
        self.assertEqual(controller.selected_techniques, [])

        strategy = next(s for s in self.registry.strategies if s.technique_ids)
        self.assertTrue(controller.apply_strategy(strategy.id))
        self.assertEqual(controller.selected_techniques, list(strategy.technique_ids))
        self.assertTrue(controller.toggle_transform(strategy.technique_ids[0], False))
        self.assertNotIn(strategy.technique_ids[0], controller.selected_techniques)

    def test_status_and_owner_documents(self) -> None:
        controller = self.make_controller()
        controller.set_raw_text("<script>alert(1)</script>")
        controller.set_length_limit(5)
        controller.refresh()
        info = controller.status_info()
        self.assertTrue(info.length_exceeded)
        self.assertIn("超长", info.length)
        self.assertIn("上下文", info.context)
        self.assertIn("浏览器", info.browser)
        self.assertIn("技术 0 步", info.chain)
        self.assertIn("假设 0 项", info.filters)
        self.assertIn("长度 25", info.length)
        self.assertTrue(controller.ready_message().startswith("就绪"))
        self.assertIn("注入上下文", controller.context_detail_text())
        self.assertIn("浏览器解析器", controller.browser_summary_text())
        self.assertIn("CSP", controller.csp_waf_text())
        self.assertIn("DOM sink", controller.sink_panel_text())
        self.assertIn("DOM clobbering", controller.clobber_panel_text())
        self.assertIn("mXSS", controller.mxss_panel_text())
        transform = self.registry.transforms["enc_html_decimal"]
        self.assertIn(transform.name, controller.transform_detail_text(transform))
        self.assertIn("建议", controller.filter_detail_text(self.registry.filters[0]))

    def test_placeholder_navigation_and_completion(self) -> None:
        controller = self.make_controller()
        skeleton = '{ATTR}="{PROTO}{JSCode}"'
        span = controller.select_first_placeholder(skeleton, 0, len(skeleton))
        self.assertIsNotNone(span)
        self.assertEqual(span.name, "ATTR")
        next_span = controller.advance_placeholder(skeleton, span.end)
        self.assertIsNotNone(next_span)
        self.assertEqual(next_span.name, "PROTO")
        last_span = controller.advance_placeholder(skeleton, next_span.end)
        self.assertIsNotNone(last_span)
        self.assertEqual(last_span.name, "JSCode")
        self.assertIsNone(controller.advance_placeholder(skeleton, last_span.end))
        self.assertIn("最后一个占位符", controller.feedback_message)

        controller.clear_placeholder_session()
        span = controller.select_first_placeholder(skeleton, 0, len(skeleton))
        suffix = "<!--x-->"
        controller.notify_text_change(skeleton + suffix)
        self.assertEqual(
            controller._placeholder_session.last_text_length,
            len(skeleton) + len(suffix),
        )

        candidates = controller.completion_candidates("<scr", 4)
        self.assertTrue(candidates)
        controller.set_completion_results(candidates)
        self.assertTrue(controller.completion_visible)
        controller.move_completion(1)
        self.assertEqual(controller.completion_index, 1 % len(candidates))
        controller.close_completion()
        self.assertFalse(controller.completion_visible)
        self.assertFalse(controller.toggle_completion())
        self.assertTrue(controller.toggle_completion())

    def test_search_actions_templates_codec_and_snapshot(self) -> None:
        controller = self.make_controller()
        hits = controller.search("onerror")
        self.assertTrue(hits)
        context_hit = next(h for h in controller.search("HTML 属性") if h.action == "switch_context")
        action, insert, label = controller.apply_search_hit(context_hit)
        self.assertEqual(action, "none")
        self.assertEqual(controller.context.id, context_hit.target_id)
        self.assertIn("已切换上下文", controller.feedback_message)

        event_hit = next(
            h
            for h in controller.search("onerror")
            if h.kind == "event" and h.action == "insert"
        )
        action, insert, label = controller.apply_search_hit(event_hit)
        self.assertEqual(action, "insert")
        self.assertIn("onerror", insert)
        self.assertTrue(label)

        controller.switch_context("html_text")
        controller.raw_text = "<img src=x onerror=alert(1)>"
        snapshot = controller.refresh_snapshot()
        build, recommendation = controller.compute_refresh_from_snapshot(snapshot)
        self.assertIn("onerror", build.preview)
        controller.apply_refresh(build, recommendation)
        self.assertEqual(controller.preview_text, build.preview)

        templates = controller.filtered_templates("")
        self.assertTrue(templates)
        query = templates[0].name.split()[0]
        self.assertTrue(controller.filtered_templates(query))

        ok, result = controller.run_codec("encode", "<script>")
        self.assertTrue(ok)
        self.assertIn("&#60;", result)
        controller.set_codec("base64")
        ok, encoded = controller.run_codec("encode", "alert(1)")
        self.assertTrue(ok)
        self.assertEqual(encoded, "YWxlcnQoMSk=")
        ok, decoded = controller.run_codec("decode", encoded)
        self.assertTrue(ok)
        self.assertEqual(decoded, "alert(1)")
        controller.set_codec("charset_view")
        ok, _result = controller.run_codec("decode", "abc")
        self.assertFalse(ok)
        self.assertIn("没有解码方向", controller.feedback_message)


if __name__ == "__main__":
    unittest.main()
