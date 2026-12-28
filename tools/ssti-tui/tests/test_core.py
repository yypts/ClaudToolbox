from __future__ import annotations

import ast
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import textwrap
import unittest
from urllib.parse import quote

from ssti_tui.chains import BUILTIN_CHAINS
from ssti_tui.context_builder import build_context_result, parameter_shapes
from ssti_tui.engines import ENGINES, ENGINE_ORDER
from ssti_tui.filters import FILTER_CATEGORIES
from ssti_tui.models import ContextMode
from ssti_tui.pipeline import Pipeline
from ssti_tui.presets import ASSUMPTIONS, STRATEGIES, TEMPLATES
from ssti_tui.recommender import Recommender
from ssti_tui.registry import load_registry
from ssti_tui.syntax import convert_unsupported, detect_unsupported
from ssti_tui.transforms import BUILTIN_TRANSFORMS
from ssti_tui.transforms.attrs import attr_filter, bracket_access, string_concat
from ssti_tui.transforms.encoding import url_encode_double, url_encode_once
from ssti_tui.transforms.split import underscore_split
from ssti_tui import cli
from ssti_tui.yaml_loader import load_yaml


ROOT = Path(__file__).resolve().parents[1]


class BuiltinInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = load_registry(project_dir=ROOT, user_dir=Path("/tmp/ssti-tui-no-user-config-tests"))

    def test_engines_cover_required_engines(self) -> None:
        self.assertGreaterEqual(len(self.registry.engines), 22)
        required = {
            "jinja2", "twig", "smarty", "freemarker", "velocity", "thymeleaf",
            "spel", "ognl", "mvel", "jexl", "groovy", "erb", "ejs",
            "handlebars", "mustache", "razor", "pug", "django", "tornado",
            "mako", "nunjucks", "pebble",
        }
        self.assertTrue(required.issubset(self.registry.engines))
        for engine in self.registry.ordered_engines():
            with self.subTest(engine=engine.id):
                self.assertTrue(engine.probe_expressions())
                self.assertTrue(engine.comment_style())
                self.assertTrue(engine.syntax_variants())
                self.assertTrue(engine.keywords())
                self.assertTrue(engine.sandbox_notes())
                self.assertEqual(len(engine.filters()), len(FILTER_CATEGORIES))
                self.assertIsInstance(engine.concat("a", "b"), str)
                self.assertIsInstance(engine.attr_access("obj", "attr"), str)
                self.assertIsInstance(engine.function_call("fn", "args"), str)

    def test_transform_inventory_and_metadata(self) -> None:
        self.assertGreaterEqual(len(BUILTIN_TRANSFORMS), 50)
        self.assertGreaterEqual(len(self.registry.transforms), 50)
        ids = [item.id for item in BUILTIN_TRANSFORMS]
        self.assertEqual(len(ids), len(set(ids)))
        samples = [
            "{{7*7}}", "{{'__class__'}}", "{{ request.__class__ }}",
            "{{ request['__class__'] }}", "{{7 * 7}}", "{INCLUDE}", "{EXTENDS}",
            "{{7*7}}\r\n", 'value="{{7*7}}"', "${7*7}", "<%= 7*7 %>",
        ]
        for transform in BUILTIN_TRANSFORMS:
            with self.subTest(transform=transform.id):
                self.assertTrue(transform.name)
                self.assertTrue(transform.category)
                self.assertTrue(transform.description)
                self.assertTrue(transform.applicable_when)
                self.assertTrue(transform.risk_note)
                self.assertTrue(transform.engine_scope)
                self.assertTrue(transform.context_scope)
                for sample in samples:
                    result = transform.apply(sample)
                    self.assertIsInstance(result, str)
        for name in {
            "url_encode", "url_encode_double", "url_encode_partial", "unicode_escape",
            "utf8_overlong", "html_entity", "hex_escape", "octal_escape",
            "base64_placeholder", "case_mix", "whitespace_control", "whitespace_tabs",
            "whitespace_newline", "whitespace_crlf", "null_byte", "backslash_escape",
            "comment_insert", "raw_wrap", "set_segment", "with_segment", "filter_wrap",
            "double_curly_split", "tag_split", "quote_replace", "quote_mix", "bracket_swap",
            "dot_split", "underscore_split", "class_split", "mro_split", "subclasses_split",
            "popen_split", "os_split", "subprocess_split", "globals_split", "builtins_split",
            "import_split", "eval_split", "exec_split", "request_chain", "config_chain",
            "self_chain", "cycler_chain", "joiner_chain", "namespace_chain", "lipsum_chain",
            "dict_chain", "range_chain", "bracket_access", "attr_filter", "getattr_placeholder",
            "dict_key_access", "array_index", "string_slice", "format_concat", "replace_concat",
            "join_concat", "map_chain", "selectattr_chain", "default_fallback", "safe_raw",
            "lower_upper", "reverse_transform", "trim_transform", "length_probe", "if_wrap",
            "for_wrap", "macro_placeholder", "include_placeholder", "extends_placeholder",
            "set_assign_placeholder", "with_scope_placeholder", "filter_block_placeholder",
            "raw_block_placeholder", "verbatim_placeholder", "html_attr_escape", "js_string_escape",
            "json_value_escape", "url_param_escape", "header_escape", "number_context_escape",
            "string_context_escape", "filter_chain_escape", "inheritance_escape",
            "macro_context_escape", "quote_split", "string_concat", "double_underscore_split",
        }:
            self.assertIn(name, self.registry.transforms, name)

    def test_chain_inventory_requirements(self) -> None:
        self.assertGreaterEqual(len(BUILTIN_CHAINS), 50)
        required = {
            "jinja2-mro-subclasses", "jinja2-config-globals", "jinja2-request-globals",
            "jinja2-self-globals", "jinja2-cycler-globals", "jinja2-lipsum-globals",
            "jinja2-attr-bypass", "jinja2-join-trick", "jinja2-file-read",
            "twig-filter-system", "twig-map-system", "twig-filter-passthru",
            "twig-undefined-filter", "twig-static-call", "twig-file-read", "twig-sandbox-note",
            "freemarker-new-execute", "freemarker-new-objectconstructor", "freemarker-new-jython",
            "freemarker-assign-execute", "freemarker-file-read", "freemarker-sandbox-note",
            "velocity-class-runtime", "velocity-classtool-runtime", "velocity-reflection-runtime",
            "velocity-reflection-read", "velocity-secure-note", "smarty-bare-function",
            "smarty-php-block", "smarty-static-writefile", "smarty-static-class",
            "smarty-version-probe", "smarty-sandbox-note", "spel-type-runtime",
            "spel-processbuilder", "spel-reflection-runtime", "spel-ioUtils", "spel-file-read",
            "ognl-static-runtime", "ognl-sandbox-bypass", "ognl-read-output", "ognl-ioUtils",
            "ognl-sandbox-note", "thymeleaf-preprocess-runtime", "thymeleaf-spel-runtime",
            "thymeleaf-inline-runtime", "thymeleaf-bean-ref", "thymeleaf-sandbox-note",
            "mako-module-globals", "mako-builtins-import", "mako-file-read", "erb-backtick",
            "erb-system", "ejs-child-process", "ejs-global-process",
        }
        self.assertTrue(required.issubset(set(self.registry.chains)))
        for chain in self.registry.ordered_chains():
            with self.subTest(chain=chain.id):
                self.assertTrue(chain.engine)
                self.assertTrue(chain.name)
                self.assertTrue(chain.category)
                self.assertTrue(chain.engine_version)
                self.assertTrue(chain.chain_skeleton)
                self.assertTrue(chain.limitations)
                self.assertTrue(chain.risk_note)
                for placeholder in chain.placeholder_names:
                    self.assertIn("{" + placeholder + "}", chain.chain_skeleton)

    def test_chain_placeholders_are_not_real_targets(self) -> None:
        forbidden_fragments = ("169.254.", "127.0.0.1", "http://", "https://", "example.com", "curl ", "wget ", "bash -c", "/etc/passwd")
        for chain in self.registry.ordered_chains():
            joined = chain.chain_skeleton + "\n" + chain.example_skeleton + "\n" + "\n".join(chain.steps)
            for fragment in forbidden_fragments:
                self.assertNotIn(fragment, joined, f"{chain.id} contains {fragment!r}")
        self.assertIn("{CMD}", self.registry.get_chain("jinja2-config-globals").chain_skeleton)
        self.assertIn("{FILE}", self.registry.get_chain("jinja2-file-read").chain_skeleton)
        self.assertIn("{INDEX}", self.registry.get_chain("jinja2-mro-subclasses").chain_skeleton)
        self.assertTrue(self.registry.get_chain("freemarker-sandbox-note").risk_note)
        freemarker_note = self.registry.get_chain("freemarker-new-execute").risk_note + self.registry.get_chain("freemarker-new-execute").limitations
        self.assertIn("setNewBuiltinClassResolver", freemarker_note)

    def test_presets_inventory(self) -> None:
        self.assertGreaterEqual(len(TEMPLATES), 40)
        self.assertGreaterEqual(len(STRATEGIES), 15)
        self.assertGreaterEqual(len(ASSUMPTIONS), 25)
        self.assertGreaterEqual(len(self.registry.templates_for(self.registry.engines["jinja2"], "raw")), 25)
        self.assertGreaterEqual(len(self.registry.templates_for(self.registry.engines["freemarker"], "raw")), 20)
        self.assertGreaterEqual(len(self.registry.templates_for(self.registry.engines["jinja2"], "json")), 5)
        # Switching context must change the visible template set.
        self.assertNotEqual(
            len(self.registry.templates_for(self.registry.engines["jinja2"], "raw")),
            len(self.registry.templates_for(self.registry.engines["jinja2"], "macro")),
        )
        self.assertTrue(all(item.category for item in TEMPLATES))
        self.assertTrue(all(item.template for item in TEMPLATES))


class TransformBehaviourTests(unittest.TestCase):
    def test_required_combinations(self) -> None:
        self.assertEqual(underscore_split("{{'__class__'}}"), "{{'\\x5f\\x5fclass\\x5f\\x5f'}}")
        step1 = bracket_access("{{ request.__class__ }}")
        self.assertEqual(step1, "{{ request['__class__'] }}")
        step2 = attr_filter(step1)
        self.assertEqual(step2, "{{ request|attr('__class__') }}")
        step3 = string_concat(step2)
        self.assertEqual(step3, "{{ request|attr('__cl' + 'ass__') }}")
        self.assertEqual(url_encode_once("{{7*7}}"), "%7B%7B7%2A7%7D%7D")
        self.assertTrue(url_encode_double("{{7*7}}").startswith("%25"))

    def test_real_use_cases(self) -> None:
        registry = load_registry(project_dir=ROOT, user_dir=Path("/tmp/ssti-tui-no-user-config-tests"))
        transforms = registry.transforms
        self.assertEqual(transforms["quote_replace"].apply("{{'a'}}"), '{{"a"}}')
        self.assertEqual(transforms["whitespace_control"].apply("{{ 7*7 }}"), "{{- 7*7 -}}")
        self.assertEqual(transforms["whitespace_trim_spaces"].apply("{{ 7*7 }}"), "{{7*7}}")
        self.assertEqual(transforms["base64_placeholder"].apply("abc"), "{BASE64:YWJj}")
        self.assertEqual(transforms["class_split"].apply("{{'__class__'}}"), "{{'_' + '_' + 'class' + '_' + '_'}}")
        self.assertEqual(transforms["request_chain"].apply("{{ {OBJ}.__class__ }}"), "{{ request.__class__ }}")
        self.assertEqual(transforms["url_encode"].apply("{{7*7}}"), "%7B%7B7%2A7%7D%7D")
        with self.assertRaises(KeyError):
            transforms["does-not-exist"]


class PipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry(project_dir=ROOT, user_dir=Path("/tmp/ssti-tui-no-user-config-tests"))

    def test_step_trace_and_removal_recompute(self) -> None:
        pipeline = Pipeline(self.registry, ("bracket_access", "attr_filter", "string_concat"))
        engine = self.registry.engines["jinja2"]
        result = pipeline.run("{{ request.__class__ }}", engine)
        self.assertEqual([step.transform_id for step in result.steps], ["bracket_access", "attr_filter", "string_concat"])
        self.assertEqual(result.final_text, "{{ request|attr('__cl' + 'ass__') }}")
        self.assertTrue(all(step.before != step.after for step in result.steps))
        self.assertEqual(result.steps[1].before, result.steps[0].after)
        self.assertEqual(result.steps[2].before, result.steps[1].after)
        pipeline.remove_at(1)
        after_removal = pipeline.run("{{ request.__class__ }}", engine)
        self.assertEqual(after_removal.final_text, "{{ request['__cl' + 'ass__'] }}")
        self.assertEqual([step.transform_id for step in after_removal.steps], ["bracket_access", "string_concat"])

    def test_unknown_step_warns_and_no_side_effects(self) -> None:
        pipeline = Pipeline(self.registry, ("missing-transform",))
        result = pipeline.run("{{7*7}}", self.registry.engines["jinja2"])
        self.assertTrue(result.warnings)
        self.assertEqual(result.final_text, "{{7*7}}")
        self.assertFalse(result.steps[0].changed)


class ContextAndRecommendationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry(project_dir=ROOT, user_dir=Path("/tmp/ssti-tui-no-user-config-tests"))
        self.recommender = Recommender(self.registry)

    def test_json_wrapper(self) -> None:
        context = self.registry.contexts["json"]
        result = build_context_result(context, "{{7*7}}", engine_name="Jinja2")
        self.assertEqual(result.final_text, '{"key": "{{7*7}}"}')
        self.assertEqual(json.loads(result.final_text)["key"], "{{7*7}}")
        self.assertTrue(result.wrapped)
        self.assertTrue(any("JSON" in note for note in result.notes))

    def test_url_wrapper_and_param_shapes(self) -> None:
        context = self.registry.contexts["url_param"]
        result = build_context_result(context, "{{7*7}}", engine_name="Jinja2", param_name="q")
        self.assertEqual(result.final_text, "?q=" + quote("{{7*7}}", safe=""))
        shapes = dict(parameter_shapes("{{7*7}}", "q"))
        self.assertEqual(set(shapes), {"query", "append", "json body", "form", "header"})
        self.assertEqual(shapes["query"], "?q=" + quote("{{7*7}}", safe=""))
        self.assertTrue(shapes["append"].startswith("&q="))
        self.assertEqual(json.loads(shapes["json body"]), {"q": "{{7*7}}"})
        self.assertIn("q:", shapes["header"])

    def test_param_mode_uses_param_name(self) -> None:
        context = self.registry.contexts["json"]
        result = build_context_result(context, "{{7*7}}", param_name="payload", param_mode=True)
        self.assertEqual(json.loads(result.final_text), {"payload": "{{7*7}}"})
        context = self.registry.contexts["raw"]
        result = build_context_result(context, "{{7*7}}", param_name="payload", param_mode=True)
        self.assertEqual(result.final_text, "?payload=" + quote("{{7*7}}", safe=""))

    def test_underscore_recommendations(self) -> None:
        recs = self.recommender.recommend_transforms("jinja2", "raw", {"underscore_filtered"}, ())
        ids = {item.id for item in recs}
        for required in ("underscore_split", "bracket_access", "attr_filter", "string_concat"):
            self.assertIn(required, ids)

    def test_twig_chain_recommendations(self) -> None:
        recs = self.recommender.recommend_chains("twig", {"underscore_filtered"})
        ids = [item.id for item in recs]
        self.assertIn("twig-filter-system", ids)
        self.assertIn("twig-map-system", ids)
        self.assertTrue(all("filter/map" in item.note for item in recs))
        self.assertTrue(any("未被沙箱禁止" in item.note for item in recs))

    def test_all_quotes_recommendations_and_conflict(self) -> None:
        recs = self.recommender.recommend_transforms("jinja2", "raw", {"all_quotes_filtered"}, ())
        ids = {item.id for item in recs}
        self.assertTrue({"string_concat", "unicode_escape", "url_encode", "filter_wrap"} & ids)
        self.assertTrue({"filter_wrap", "filter_block_placeholder"} & ids)
        conflicts = self.recommender.conflict_messages("jinja2", "raw", {"all_quotes_filtered"}, ("quote_split",))
        self.assertTrue(any("引号均被过滤" in item and "引号拆分" in item for item in conflicts))
        self.assertEqual(self.recommender.conflict_messages("jinja2", "raw", {"all_quotes_filtered"}, ()), [])

    def test_length_limit_conflict(self) -> None:
        messages = self.recommender.conflict_messages("jinja2", "raw", {"length_limit"}, (), final_text="x" * 150)
        self.assertTrue(any("长度限制" in message for message in messages))

    def test_engine_mismatch_warning(self) -> None:
        recs = self.recommender.recommend_transforms("twig", "raw", {"underscore_filtered"}, ())
        ids = {item.id for item in recs}
        self.assertNotIn("attr_filter", ids)  # Jinja-only attr filter is not recommended on Twig.
        messages = self.recommender.conflict_messages("freemarker", "raw", (), ("attr_filter",))
        self.assertTrue(any("兼容性" in message for message in messages))


class SyntaxAndFingerprintTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = load_registry(project_dir=ROOT, user_dir=Path("/tmp/ssti-tui-no-user-config-tests"))

    def test_equivalence_detection(self) -> None:
        freemarker = self.registry.engines["freemarker"]
        jinja = self.registry.engines["jinja2"]
        unsupported = detect_unsupported("{{7*7}}", freemarker)
        self.assertEqual([item.pattern.id for item in unsupported], ["mustache"])
        converted, changes = convert_unsupported("?name={{7*7}}", freemarker)
        self.assertEqual(converted, "?name=${7*7}")
        self.assertEqual(changes, [("{{7*7}}", "${7*7}")])
        self.assertEqual(jinja.equivalent("{{7*7}}", freemarker), "${7*7}")
        self.assertEqual(freemarker.equivalent("{{7*7}}", jinja), "{{7*7}}")
        self.assertEqual(detect_unsupported("${7*7}", freemarker), [])
        self.assertEqual(detect_unsupported("{{7*7}}", jinja), [])
        # Thymeleaf inline is a larger wrapper and must be handled as one unit.
        converted, changes = convert_unsupported("[[${7*7}]]", freemarker)
        self.assertEqual(converted, "${7*7}")
        self.assertEqual(len(changes), 1)

    def test_smart_fingerprint_without_nested_false_positive(self) -> None:
        hints = self.registry.fingerprint_hints("{{7*7}}")
        names = {name for name, _probe in hints}
        self.assertIn("Jinja2", names)
        self.assertIn("Twig", names)
        self.assertNotIn("Smarty", names)
        self.assertEqual({name for name, _probe in self.registry.fingerprint_hints("{{7*7}}")}, names)
        smarty_hints = {name for name, _probe in self.registry.fingerprint_hints("{7*7}")}
        self.assertEqual(smarty_hints, {"Smarty"})
        self.assertIn("Freemarker", {name for name, _probe in self.registry.fingerprint_hints("${7*7}")})
        self.assertEqual({name for name, _probe in self.registry.fingerprint_hints("?name={{7*7}}")}, names)
        self.assertEqual(self.registry.fingerprint_hints(""), [])

    def test_engine_reference_and_chain_reference_rows(self) -> None:
        engine_rows = self.registry.engine_reference_rows()
        self.assertGreaterEqual(len(engine_rows), 10)
        self.assertEqual(len(engine_rows[0]), 8)
        self.assertTrue(all(row[1] for row in engine_rows))
        tech_rows = self.registry.transform_reference_rows()
        self.assertEqual(len(tech_rows), len(self.registry.transforms))
        chain_rows = self.registry.chain_reference_rows()
        self.assertEqual(len(chain_rows), len(self.registry.chains))
        self.assertTrue(all(len(row) == 7 for row in chain_rows))


class PresetLoadingTests(unittest.TestCase):
    def test_yaml_subset(self) -> None:
        data = load_yaml(
            textwrap.dedent(
                """
                engines:
                  - id: demo
                    name: "Demo Engine"
                    tags: [a, b]
                    config:
                      nested: true
                    text: |
                      first line
                      second line
                """
            )
        )
        self.assertEqual(data["engines"][0]["name"], "Demo Engine")
        self.assertEqual(data["engines"][0]["tags"], ["a", "b"])
        self.assertIs(data["engines"][0]["config"]["nested"], True)
        self.assertIn("second line", data["engines"][0]["text"])

    def test_yaml_json_passthrough(self) -> None:
        self.assertEqual(load_yaml('{"a": [1, 2, {"b": true}]}'), {"a": [1, 2, {"b": True}]})

    def test_custom_transforms_and_chains_loaded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user = root / "user"
            user.mkdir()
            (user / "transforms.yaml").write_text(
                textwrap.dedent(
                    """
                    transforms:
                      - id: wrap_accept
                        name: 验收自定义包裹
                        category: F · 自定义
                        description: 双方括号包裹用于验收。
                        op: wrap
                        prefix: "[["
                        suffix: "]]"
                        example: "abc → [[abc]]"
                        tags: [underscore_filtered]
                        risk_note: 仅验收示例。
                    """
                ),
                encoding="utf-8",
            )
            (user / "chains.yaml").write_text(
                textwrap.dedent(
                    """
                    chains:
                      - id: custom-demo-chain
                        engine: jinja2
                        name: 自定义验收对象链
                        category: info_leak
                        chain_skeleton: "{{ {OBJ}.__class__.__name__ }}"
                        entry_object: "{OBJ}"
                        steps:
                          - 取对象类型
                          - 输出类型名
                        engine_version: "Jinja2 3.x"
                        prerequisites:
                          - 仅用于验收占位符解析
                        limitations: 仅示例，不含攻击命令。
                        placeholder_names: [OBJ]
                        risk_note: 自定义示例；占位符未替换。
                    """
                ),
                encoding="utf-8",
            )
            registry = load_registry(project_dir=root / "project", user_dir=user)
            self.assertEqual(registry.load_warnings, [])
            self.assertIn("wrap_accept", registry.transforms)
            self.assertEqual(registry.transforms["wrap_accept"].apply("x"), "[[x]]")
            self.assertEqual(registry.transforms["wrap_accept"].source, "custom")
            self.assertIn("custom-demo-chain", registry.chains)
            self.assertEqual(registry.chains["custom-demo-chain"].placeholder_names, ("OBJ",))
            chain_ids = {chain.id for chain in registry.chains_for(registry.engines["jinja2"], query="custom")}
            self.assertIn("custom-demo-chain", chain_ids)
            self.assertIn("custom-demo-chain", {chain.id for chain in registry.chains_for(registry.engines["jinja2"])})
            rec = Recommender(registry)
            ids = {item.id for item in rec.recommend_transforms("jinja2", "raw", set(), ())}
            self.assertIn("wrap_accept", ids)
            # Rendered through the UI-facing reference table too.
            self.assertIn("wrap_accept", "\n".join(row[0] for row in registry.transform_reference_rows()))

    def test_user_layer_overrides_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            (project / "presets").mkdir(parents=True)
            user = root / "user"
            user.mkdir()
            for path, prefix, suffix in (
                ((project / "presets") / "transforms.yaml", "P", "P"),
                (user / "transforms.yaml", "U", "U"),
            ):
                path.write_text(
                    textwrap.dedent(
                        f"""
                        - id: precedence_demo
                          name: 优先级演示 {prefix}
                          op: wrap
                          prefix: "{prefix}["
                          suffix: "{suffix}]"
                        """
                    ),
                    encoding="utf-8",
                )
            registry = load_registry(project_dir=project, user_dir=user)
            self.assertEqual(registry.transforms["precedence_demo"].name, "优先级演示 U")
            self.assertEqual(registry.transforms["precedence_demo"].apply("x"), "U[xU]")

    def test_project_presets_and_engines_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "project"
            (project / "presets").mkdir(parents=True)
            (project / "presets" / "engines.yaml").write_text(
                textwrap.dedent(
                    """
                    engines:
                      - id: jinja2
                        name: "Jinja2 (project override)"
                        probes: ["{{7*7}}", "{{ project_probe }}"]
                      - id: demo
                        name: Demo Engine
                        language: Python
                        family: jinja
                        primary_open: "{{"
                        primary_close: "}}"
                        probe_exprs: ["{{7*7}}"]
                        filter_profile: jinja
                        filter_overrides:
                          upper: "{{ x|upper }}"
                    """
                ),
                encoding="utf-8",
            )
            registry = load_registry(project_dir=project, user_dir=root / "user")
            self.assertEqual(registry.engines["jinja2"].name, "Jinja2 (project override)")
            self.assertIn("{{ project_probe }}", registry.engines["jinja2"].probe_expressions())
            self.assertIn("demo", registry.engines)
            self.assertEqual(registry.engines["demo"].filters()[1].syntax, "{{ x|upper }}")

    def test_malformed_preset_is_reported_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user = root / "user"
            user.mkdir()
            (user / "chains.yaml").write_text("chains:\n  - id: missing-everything\n    engine: jinja2\n", encoding="utf-8")
            registry = load_registry(project_dir=root / "project", user_dir=user)
            self.assertTrue(any("missing-everything" in warning for warning in registry.load_warnings))
            self.assertNotIn("missing-everything", registry.chains)

    def test_example_files_parse(self) -> None:
        for path in sorted((ROOT / "examples").glob("*.yaml")):
            with self.subTest(path=path.name):
                data = load_yaml(path.read_text(encoding="utf-8"))
                self.assertIsInstance(data, (list, dict))
        presets_readme = ROOT / "presets" / "README.md"
        self.assertTrue(presets_readme.exists())


class CliAndSafetyTests(unittest.TestCase):
    def test_cli_listing_helpers(self) -> None:
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = cli.main(["--list-presets", "--user-dir", "/tmp/ssti-tui-no-user-config-tests"])
        self.assertEqual(code, 0)
        self.assertIn("engines=22", stream.getvalue())
        self.assertIn("transforms=", stream.getvalue())

    def test_no_network_or_execution_imports(self) -> None:
        forbidden_modules = {"requests", "httpx", "aiohttp", "socket", "subprocess", "urllib.request", "http.client"}
        forbidden_calls = {"eval", "exec", "compile", "system", "popen", "spawn", "run"}
        for path in sorted((ROOT / "ssti_tui").rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_modules, f"{path}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    root = (node.module or "").split(".")[0]
                    self.assertNotIn(root, forbidden_modules, f"{path}: from {node.module}")
                elif isinstance(node, ast.Call):
                    func = node.func
                    name = ""
                    if isinstance(func, ast.Name):
                        name = func.id
                    elif isinstance(func, ast.Attribute):
                        name = func.attr
                    if isinstance(func, ast.Name) and name in {"eval", "exec", "compile"}:
                        self.fail(f"{path}: suspicious execution call {name}() at line {node.lineno}")
                    if isinstance(func, ast.Attribute) and name in {"create_connection", "urlopen"}:
                        self.fail(f"{path}: suspicious network call {name}() at line {node.lineno}")

    def test_templates_and_chains_keep_placeholders(self) -> None:
        self.assertTrue(any("{CMD}" in item.template for item in TEMPLATES))
        self.assertTrue(any("{FILE}" in item.template for item in TEMPLATES))
        self.assertTrue(any("{SLEEP}" in item.template or "{CALLBACK}" in item.template for item in TEMPLATES))
        self.assertTrue(any("{INDEX}" in chain.chain_skeleton for chain in BUILTIN_CHAINS))
        for template in TEMPLATES:
            self.assertNotRegex(template.template, r"https?://(?!\{HTTP\})")
            for fragment in ("169.254.", "127.0.0.1", "/etc/passwd", "id;", "whoami"):
                self.assertNotIn(fragment, template.template, f"{template.id} contains {fragment!r}")

    def test_runtime_safety_grep_on_imports(self) -> None:
        # A lightweight text check for obvious network imports in the
        # executable package (belt and braces alongside the AST test).
        source = "\n".join(path.read_text(encoding="utf-8") for path in (ROOT / "ssti_tui").rglob("*.py"))
        for token in ("import requests", "import httpx", "import aiohttp", "import socket", "import subprocess", "from subprocess import"):
            self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()
