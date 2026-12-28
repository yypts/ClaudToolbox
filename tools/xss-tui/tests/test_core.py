from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from xss_tui.contexts.base import ContextIssue
from xss_tui.context_builder import build_result
from xss_tui.encoders import (
    charset_view,
    decode_base64,
    decode_css,
    decode_html,
    decode_js_escapes,
    decode_url_double,
    encode_base64,
    encode_css,
    encode_html_decimal,
    encode_js_unicode,
    encode_url_double,
)
from xss_tui.mxss_catalog import GLOBAL_NOTE
from xss_tui.pipeline import rerun_without, run_pipeline
from xss_tui.recommender import recommend
from xss_tui.registry import load_registry
from xss_tui.search import search_registry
from xss_tui.transforms.encoding import (
    BacktickCallTransform,
    EvalCommaTransform,
    HtmlDecimalTransform,
    MixedCaseTagTransform,
    SpaceSlashTransform,
    UrlJavascriptColonTransform,
)


class CoreTests(unittest.TestCase):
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

    def test_builtin_registry_counts_and_required_entries(self) -> None:
        registry = self.registry
        self.assertEqual(len(registry.contexts), 16)
        self.assertEqual(len(registry.browsers), 5)
        self.assertGreaterEqual(len(registry.transforms), 110)
        encoding = [t for t in registry.transform_list if t.category == "encoding"]
        tag = [t for t in registry.transform_list if t.category == "tag"]
        self.assertGreaterEqual(len(encoding), 40)
        self.assertGreaterEqual(len(tag), 30)
        self.assertGreaterEqual(len(registry.events), 60)
        self.assertGreaterEqual(len(registry.protocols), 20)
        self.assertGreaterEqual(len(registry.templates), 50)
        self.assertGreaterEqual(len(registry.strategies), 15)
        self.assertGreaterEqual(len(registry.filters), 25)
        self.assertGreaterEqual(len(registry.mxss), 6)
        self.assertGreaterEqual(len(registry.sinks), 30)
        self.assertEqual(len(registry.issues), 0)

    def test_required_events_protocols_and_mxss_metadata(self) -> None:
        registry = self.registry
        event_names = {event.name for event in registry.events}
        for required in (
            "onclick",
            "onerror",
            "onload",
            "ontoggle",
            "onanimationstart",
            "onpointerdown",
            "oncopy",
            "onresize",
            "onwebkittransitionend",
            "onenterpictureinpicture",
        ):
            self.assertIn(required, event_names)
        event = next(e for e in registry.events if e.name == "onerror")
        self.assertEqual(event.skeleton(), "onerror={JSCode}")
        protocol_ids = {p.id for p in registry.protocols}
        for required in (
            "javascript",
            "data_html",
            "data_html_b64",
            "data_svg",
            "data_svg_b64",
            "vbscript",
            "srcdoc",
            "formaction",
            "xlink_href",
            "form_action",
            "script_src",
        ):
            self.assertIn(required, protocol_ids)
        self.assertIn("实际可达性依赖", GLOBAL_NOTE)
        for mxss in registry.mxss:
            self.assertTrue(mxss.browser_support)
            self.assertTrue(mxss.parser_notes)
            self.assertTrue(mxss.prerequisites)
            self.assertIn("{JSCode}", mxss.skeleton)
            self.assertNotIn("alert(", mxss.skeleton)

    def test_context_adaptation_and_warnings(self) -> None:
        registry = self.registry
        html_text = registry.contexts["html_text"]
        issue = html_text.compatibility_issue("javascript:alert(1)")
        self.assertIsInstance(issue, ContextIssue)
        self.assertIn("<a href=", issue.equivalent)
        self.assertIsNone(html_text.compatibility_issue("<script>alert(1)</script>"))

        attr_double = registry.contexts["html_attr_double"]
        self.assertEqual(attr_double.adapt('">x'), '">x')
        self.assertTrue(attr_double.is_native('">x'))
        self.assertIn("属性逃逸骨架", attr_double.escape_label)
        issue = attr_double.compatibility_issue("<img src=x onerror=alert(1)>")
        self.assertIsNotNone(issue)
        self.assertTrue(issue.equivalent.startswith('">'))

        js_single = registry.contexts["js_string_single"]
        self.assertEqual(js_single.adapt("alert(1)"), "';alert(1)//")
        self.assertTrue(js_single.is_native("';x//"))
        self.assertIsNotNone(js_single.compatibility_issue("<script>alert(1)</script>"))

        url_attr = registry.contexts["url_attribute"]
        self.assertEqual(url_attr.adapt("alert(1)"), "javascript:alert(1)")
        self.assertEqual(url_attr.adapt("javascript:alert(1)"), "javascript:alert(1)")

        json_ctx = registry.contexts["json_value"]
        self.assertEqual(json_ctx.adapt("x"), '"x"')
        srcdoc = registry.contexts["iframe_srcdoc"]
        self.assertIn("<iframe srcdoc=", srcdoc.adapt("<script>alert(1)</script>"))

    def test_required_transform_outputs(self) -> None:
        payload = "<script>alert(1)</script>"
        self.assertEqual(
            HtmlDecimalTransform().apply(payload),
            "&#60;script&#62;alert(1)&#60;/script&#62;",
        )
        self.assertEqual(
            self.registry.transforms["enc_html_hex"].apply(payload),
            "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;",
        )
        self.assertEqual(
            self.registry.transforms["enc_html_named"].apply(payload),
            "&lt;script&gt;alert(1)&lt;/script&gt;",
        )
        self.assertEqual(
            UrlJavascriptColonTransform().apply("javascript:alert(1)"),
            "javascript%3Aalert%281%29",
        )
        self.assertEqual(BacktickCallTransform().apply("alert(1)"), "alert`1`")
        self.assertEqual(EvalCommaTransform().apply("alert(1)"), 'ev' + 'al("alert(1)")')
        self.assertEqual(
            SpaceSlashTransform().apply("<img src=x onerror=alert(1)>"),
            "<img/src=x/onerror=alert(1)>",
        )
        self.assertEqual(
            MixedCaseTagTransform().apply("<script>alert(1)</script>"),
            "<ScRiPt>alert(1)</ScRiPt>",
        )
        self.assertEqual(
            self.registry.transforms["tag_non_script_img"].apply(payload),
            '<img src=x onerror="alert(1)">',
        )
        self.assertEqual(
            self.registry.transforms["tag_details_ontoggle"].apply("alert(1)"),
            '<details open ontoggle="alert(1)">',
        )

    def test_pipeline_trace_and_recompute_after_removal(self) -> None:
        registry = self.registry
        transforms = [registry.transforms[tid] for tid in ("tag_self_closing", "enc_space_slash", "tag_attr_unquoted")]
        payload = "<img src=x onerror=alert(1)>"
        result = run_pipeline(payload, transforms)
        self.assertEqual(result.final, "<img/src=x/onerror=alert(1)>")
        self.assertEqual([step.transform_id for step in result.steps], [t.id for t in transforms])
        self.assertEqual(result.steps[0].after, "<img/src=x onerror=alert(1)>")
        self.assertEqual(result.steps[1].after, "<img/src=x/onerror=alert(1)>")
        self.assertEqual(result.steps[2].after, "<img/src=x/onerror=alert(1)>")

        removed_middle = rerun_without(payload, transforms, 1)
        self.assertEqual([s.transform_id for s in removed_middle.steps], ["tag_self_closing", "tag_attr_unquoted"])
        self.assertEqual(removed_middle.final, "<img/src=x onerror=alert(1)>")
        self.assertNotEqual(removed_middle.steps[-1].before, result.steps[-1].before)

    def test_recommendations_conflicts_and_browser_hints(self) -> None:
        registry = self.registry
        html_text = registry.contexts["html_text"]
        chrome = registry.browsers["chrome"]
        firefox = registry.browsers["firefox"]
        self.assertIn("Firefox", firefox.brief_difference(chrome))
        for term in ("javascript:", "data:", "srcdoc"):
            self.assertIn(term, firefox.brief_difference(chrome))

        space = recommend(
            registry,
            context=html_text,
            browser=chrome,
            selected_ids=[],
            active_filters=["filter_space"],
            final_payload="<img src=x onerror=alert(1)>",
        )
        top_ids = [item.transform_id for item in space.items[:8]]
        for required in ("enc_space_slash", "enc_space_tab", "enc_space_newline", "enc_space_comment"):
            self.assertIn(required, top_ids)

        parens = recommend(
            registry,
            context=registry.contexts["html_attr_double"],
            browser=firefox,
            selected_ids=[],
            active_filters=["filter_parens"],
            final_payload="alert(1)",
        )
        self.assertEqual(
            [item.transform_id for item in parens.items[:3]],
            ["enc_backtick_call", "enc_paren_template", "enc_eval_comma"],
        )

        script = recommend(
            registry,
            context=html_text,
            browser=firefox,
            selected_ids=["tag_script_slash_x"],
            active_filters=["filter_script_keyword"],
            final_payload='<script/x>alert(1)</script>',
        )
        self.assertTrue(any("script" in line for line in script.conflicts))
        rec_ids = {item.transform_id for item in script.items}
        for required in ("tag_non_script_img", "evt_wrap_img_onerror", "tag_svg_namespace", "enc_html_decimal"):
            self.assertIn(required, rec_ids)

        length = recommend(
            registry,
            context=html_text,
            browser=chrome,
            selected_ids=[],
            active_filters=["filter_length_limit"],
            final_payload="<svg/onload=alert(1)>",
            length_limit=5,
        )
        self.assertTrue(length.length_exceeded)
        self.assertTrue(any("长度" in line for line in length.conflicts))

    def test_encoders_and_codecs_roundtrip(self) -> None:
        text = "<script>alert(1)</script>"
        entity = encode_html_decimal(text)
        self.assertEqual(decode_html(entity), text)
        double = encode_url_double(text)
        self.assertIn("%25", double)
        self.assertEqual(decode_url_double(double), text)
        unicode_escaped = encode_js_unicode("alert(1)")
        self.assertTrue(unicode_escaped.startswith("\\u0061"))
        self.assertEqual(decode_js_escapes(unicode_escaped), "alert(1)")
        b64 = encode_base64("alert(1)")
        self.assertEqual(decode_base64(b64), "alert(1)")
        css = encode_css("<script>")
        self.assertIn("\\3c ", css)
        self.assertEqual(decode_css(css), "<script>")
        view = charset_view("A中")
        self.assertIn("UTF-8", view)
        self.assertIn("Latin-1", view)
        self.assertIn("ASCII", view)

    def test_build_result_edge_cases(self) -> None:
        registry = self.registry
        build = build_result(
            context=registry.contexts["html_text"],
            browser=registry.browsers["chrome"],
            raw="<script>alert(1)</script>",
            transforms=[registry.transforms["enc_html_decimal"]],
        )
        self.assertEqual(build.preview, "&#60;script&#62;alert(1)&#60;/script&#62;")
        self.assertEqual([step.transform_id for step in build.pipeline.steps], ["enc_html_decimal"])
        queued = build_result(
            context=registry.contexts["html_text"],
            browser=registry.browsers["chrome"],
            raw="",
            transforms=[registry.transforms["enc_html_decimal"]],
        )
        self.assertEqual(queued.preview, "")
        self.assertEqual(len(queued.pipeline.steps), 1)

    def test_yaml_custom_transform_restart_and_other_presets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user = root / "user"
            user.mkdir()
            (user / "transforms.yaml").write_text(
                textwrap.dedent(
                    """
                    transforms:
                      - id: custom_suffix
                        name: 自定义后缀
                        category: encoding
                        description: 追加演示注释标记
                        applicable_when: [filter_waf_regex]
                        example: "x<!--x-->"
                        operation:
                          type: suffix
                          value: "<!--x-->"
                      - id: custom_regex
                        name: 自定义正则
                        category: tag
                        description: 正则替换
                        operation:
                          type: regex_replace
                          pattern: "on([a-z]+)="
                          replacement: "oN\\\\1="
                          flags: "i"
                    """
                ),
                encoding="utf-8",
            )
            registry = load_registry(project_dir=root / "project", user_dir=user)
            self.assertIn("custom_suffix", registry.transforms)
            self.assertEqual(registry.transforms["custom_suffix"].apply("abc"), "abc<!--x-->")
            self.assertEqual(registry.transforms["custom_regex"].apply("<img onerror=x>"), "<img oNerror=x>")
            rec = recommend(
                registry,
                context=registry.contexts["html_text"],
                browser=registry.browsers["chrome"],
                selected_ids=[],
                active_filters=[],
                final_payload="abc",
            )
            self.assertIn("custom_suffix", [item.transform_id for item in rec.items])
            self.assertEqual(registry.issues, [])

    def test_yaml_contexts_browsers_and_invalid_entries_are_nonfatal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user = root / "user"
            user.mkdir()
            (user / "contexts.yaml").write_text(
                "contexts:\n  - id: demo_ctx\n    name: 演示上下文\n    probe_skeleton: \"[{MARKER}]\"\n    wrapper_prefix: \"[\"\n    wrapper_suffix: \"]\"\n",
                encoding="utf-8",
            )
            (user / "browsers.yaml").write_text(
                "browsers:\n  - id: demo_browser\n    name: 演示浏览器\n    engine: Demo\n",
                encoding="utf-8",
            )
            (user / "transforms.yaml").write_text(
                "transforms:\n  - id: bad_entry\n    name: 坏条目\n    operation:\n      type: unknown\n",
                encoding="utf-8",
            )
            registry = load_registry(project_dir=root / "project", user_dir=user)
            self.assertIn("demo_ctx", registry.contexts)
            self.assertEqual(registry.contexts["demo_ctx"].adapt("x"), "[x]")
            self.assertIn("demo_browser", registry.browsers)
            self.assertNotIn("bad_entry", registry.transforms)
            self.assertTrue(any("bad_entry" in issue.message or "operation" in issue.message for issue in registry.issues))

    def test_search_covers_categories(self) -> None:
        for query, expected_kind in (
            ("onerror", "event"),
            ("javascript:", "protocol"),
            ("HTML 属性", "context"),
            ("Firefox", "browser"),
            ("空格被过滤", "filter"),
            ("data:text/html", "protocol"),
            ("反引号调用", "transform"),
        ):
            hits = search_registry(self.registry, query, limit=10)
            self.assertTrue(any(hit.kind == expected_kind for hit in hits), (query, [h.key for h in hits]))


if __name__ == "__main__":
    unittest.main()
