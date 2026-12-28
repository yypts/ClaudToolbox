from __future__ import annotations

from pathlib import Path
import tempfile
import textwrap
import unittest

from sqli_tui.completion import CompletionEngine
from sqli_tui.constants import DIALECT_ORDER
from sqli_tui.dialects import all_dialects, get_dialect
from sqli_tui.dialects.adapter import (
    adapt_text,
    analyze,
    apply_replacements,
    foreign_prefix_suggestions,
)
from sqli_tui.metadata_presets import parse_metadata_file
from sqli_tui.placeholders import find_placeholders
from sqli_tui.preset_store import load_preset_store, set_repository
from sqli_tui.waf import (
    WafDataError,
    apply_waf,
    build_custom_rule,
    parse_waf_file,
)
from sqli_tui.yaml_loader import load_yaml


class PresetTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.project = root / "project"
        self.user = root / "user"
        self.project.mkdir()
        self.user.mkdir()
        self.store = load_preset_store(
            project_dir=self.project,
            user_dir=self.user,
        )
        set_repository(self.store)

    def tearDown(self) -> None:
        self._tmp.cleanup()


class BuiltinPresetTests(PresetTestCase):
    def test_every_dialect_has_full_function_and_injection_data(self) -> None:
        required_categories = {
            "string",
            "aggregate",
            "datetime",
            "convert",
            "conditional",
            "system",
            "delay",
            "error",
            "hash",
            "regex",
            "json",
        }
        for dialect_name in DIALECT_ORDER:
            functions = self.store.functions_for(dialect_name)
            self.assertGreaterEqual(len(functions), 18, dialect_name)
            categories = {preset.category for preset in functions}
            self.assertTrue(
                required_categories <= categories,
                f"{dialect_name} missing {required_categories - categories}",
            )
            names = {preset.name.casefold() for preset in functions}
            self.assertEqual(len(names), len(functions), "duplicate function names")
            for preset in functions:
                self.assertEqual(preset.dialect, dialect_name)
                self.assertTrue(preset.name)
                self.assertTrue(preset.signature)
                self.assertTrue(preset.template)
                self.assertTrue(preset.description)
                self.assertTrue(preset.injection_use)
                self.assertTrue(preset.equivalent)
                self.assertIsInstance(preset.aliases, list)

            injections = self.store.injection_groups(dialect_name)
            for group in ("探测确认", "逻辑判断", "UNION 探测", "版本/身份", "时间盲注"):
                self.assertIn(group, injections, f"{dialect_name}/{group}")
                self.assertTrue(injections[group])

        self.assertFalse(self.store.issues, [str(issue) for issue in self.store.issues])
        self.assertTrue(
            Path(self.store.loaded_files[0]).name == "injections.yaml"
        )

    def test_function_preset_counts_are_plausible(self) -> None:
        counts = {name: len(self.store.functions_for(name)) for name in DIALECT_ORDER}
        self.assertGreaterEqual(counts["mysql"], 25)
        self.assertGreaterEqual(counts["mssql"], 21)
        self.assertGreaterEqual(counts["postgresql"], 19)
        self.assertGreaterEqual(counts["oracle"], 21)
        self.assertGreaterEqual(counts["sqlite"], 19)

    def test_builtin_metadata_library_covers_all_dialects(self) -> None:
        required_categories = {"database", "table", "column", "version", "identity"}
        database_tokens = {
            "mysql": "information_schema.schemata",
            "mssql": "sys.databases",
            "postgresql": "pg_database",
            "oracle": "v$database",
            "sqlite": "pragma_database_list",
        }
        column_tokens = {
            "mysql": "information_schema.columns",
            "mssql": "sys.columns",
            "postgresql": "information_schema.columns",
            "oracle": "all_tab_columns",
            "sqlite": "pragma_table_info",
        }
        counts = {}
        for dialect in DIALECT_ORDER:
            queries = self.store.metadata_for(dialect)
            counts[dialect] = len(queries)
            self.assertGreaterEqual(len(queries), 10, dialect)
            categories = {query.category for query in queries}
            self.assertTrue(
                required_categories <= categories,
                f"{dialect} missing {required_categories - categories}",
            )
            if dialect != "sqlite":
                self.assertIn("schema", categories, dialect)

            names = {query.name.casefold() for query in queries}
            self.assertEqual(len(names), len(queries), "duplicate metadata names")

            database_queries = [
                query for query in queries if query.category == "database"
            ]
            self.assertTrue(
                any(
                    database_tokens[dialect] in query.query
                    for query in database_queries
                ),
                dialect,
            )

            column_queries = [
                query for query in queries if query.category == "column"
            ]
            self.assertGreaterEqual(len(column_queries), 4, dialect)
            self.assertTrue(
                any(
                    column_tokens[dialect] in query.query
                    and query.placeholder_names() == ("table",)
                    for query in column_queries
                ),
                dialect,
            )
            for query in queries:
                self.assertTrue(query.name)
                self.assertTrue(query.title)
                self.assertTrue(query.purpose)
                self.assertTrue(query.query)
                self.assertTrue(
                    set(query.placeholder_names()) <= {"table"}
                )
                self.assertTrue(query.is_search_match(query.title))
                self.assertTrue(query.is_search_match(query.purpose[:2]))
        self.assertGreaterEqual(counts["mysql"], 10)
        self.assertGreaterEqual(counts["mssql"], 11)
        self.assertGreaterEqual(counts["postgresql"], 11)
        self.assertGreaterEqual(counts["oracle"], 12)
        self.assertGreaterEqual(counts["sqlite"], 11)
        self.assertIn(
            "metadata.yaml", [path.name for path in self.store.loaded_files]
        )

    def test_metadata_query_parser_and_placeholder_validation(self) -> None:
        valid = parse_metadata_file(
            {
                "mysql": [
                    {
                        "name": "probe",
                        "category": "column",
                        "title": "probe columns",
                        "purpose": "test",
                        "query": "SELECT '{table}'",
                    }
                ]
            },
            source="<test>",
        )
        self.assertEqual(len(valid[0]), 1)
        self.assertFalse(valid[1])
        self.assertEqual(valid[0][0].placeholder_names(), ("table",))
        invalid = parse_metadata_file(
            [{"name": "bad", "dialect": "nope", "category": "column",
              "title": "bad", "purpose": "bad", "query": "SELECT 1"}],
            source="<test>",
        )
        self.assertFalse(invalid[0])
        self.assertTrue(invalid[1])

    def test_metadata_custom_layer_override_and_append(self) -> None:
        project_presets = self.project / "presets"
        project_presets.mkdir()
        (project_presets / "metadata.yaml").write_text(
            textwrap.dedent(
                """
                - name: "mysql_databases"
                  dialect: "mysql"
                  category: "database"
                  title: "团队数据库清单"
                  purpose: "项目覆盖"
                  query: "SELECT schema_name FROM information_schema.schemata"
                - name: "project_meta"
                  dialect: "mysql"
                  category: "column"
                  title: "项目列查询"
                  purpose: "项目自定义查询"
                  query: "SELECT column_name FROM information_schema.columns WHERE table_name = '{table}'"
                """
            ),
            encoding="utf-8",
        )
        (self.user / "metadata.yaml").write_text(
            textwrap.dedent(
                """
                - name: "user_meta"
                  dialect: "sqlite"
                  category: "table"
                  title: "用户 SQLite 表"
                  purpose: "用户自定义查询"
                  query: "SELECT name FROM sqlite_master WHERE type = 'table'"
                """
            ),
            encoding="utf-8",
        )
        store = load_preset_store(project_dir=self.project, user_dir=self.user)
        self.assertFalse(store.issues, [str(issue) for issue in store.issues])
        mysql = {query.name: query for query in store.metadata_for("mysql")}
        self.assertEqual(mysql["mysql_databases"].title, "团队数据库清单")
        self.assertIn("project_meta", mysql)
        self.assertIn("metadata.yaml", [path.name for path in store.loaded_files])
        sqlite = {query.name: query for query in store.metadata_for("sqlite")}
        self.assertIn("user_meta", sqlite)

    def test_builtin_waf_profiles_loaded(self) -> None:
        profiles = {profile.name: profile for profile in self.store.waf_profiles}
        for name in (
            "space_comment",
            "space_comment_case",
            "keyword_case",
            "urlencode",
            "double_urlencode",
            "html_entity",
            "mysql_version_comment",
        ):
            self.assertIn(name, profiles)
            self.assertTrue(profiles[name].rules)
        self.assertEqual(
            apply_waf("SELECT * FROM t", profiles["space_comment"]),
            "SELECT/**/*/**/FROM/**/t",
        )
        self.assertEqual(
            apply_waf("SELECT * FROM t", profiles["space_comment_case"]),
            "SeLeCt/**/*/**/FrOm/**/t",
        )
        self.assertIn(
            "/*!50000SELECT*/",
            apply_waf("SELECT 1", profiles["mysql_version_comment"]),
        )
        encoded = apply_waf("' OR 1=1-- -", profiles["urlencode"])
        self.assertIn("%27", encoded)
        self.assertNotIn(" ", encoded)
        self.assertIn("%2520", apply_waf("a b", profiles["double_urlencode"]))
        self.assertIn("&#x27;", apply_waf("'", profiles["html_entity"]))


class DialectInterfaceTests(PresetTestCase):
    def test_required_interface(self) -> None:
        mysql = get_dialect("mysql")
        mssql = get_dialect("mssql")
        postgresql = get_dialect("postgresql")
        oracle = get_dialect("oracle")
        sqlite = get_dialect("sqlite")

        self.assertIn("#", mysql.comment_style())
        self.assertEqual(mssql.block_comment_style(), "/* ... */")
        self.assertEqual(mysql.concat("a", "b"), "CONCAT(a, b)")
        self.assertEqual(mssql.concat("a", "b"), "(a + b)")
        self.assertEqual(postgresql.concat("a", "b"), "(a || b)")
        self.assertEqual(oracle.concat("a", "b"), "(a || b)")
        self.assertEqual(sqlite.concat("a", "b"), "(a || b)")

        self.assertEqual(mysql.version_expr(), "@@version")
        self.assertEqual(postgresql.version_expr(), "version()")
        self.assertEqual(oracle.version_expr(), "banner FROM v$version")
        self.assertEqual(sqlite.version_expr(), "sqlite_version()")
        self.assertEqual(mysql.time_delay(5), "SLEEP(5)")
        self.assertIn("WAITFOR DELAY", mssql.time_delay(5))
        self.assertEqual(postgresql.time_delay(5), "pg_sleep(5)")
        self.assertIn("DBMS_PIPE", oracle.time_delay(5))
        self.assertEqual(sqlite.time_delay(5), "randomblob(50000000)")
        self.assertIn("JSON_EXTRACT", sqlite.error_expr("1"))
        self.assertIn("EXTRACTVALUE", mysql.error_expr("1"))
        self.assertIn("CONVERT(int", mssql.error_expr("1"))
        self.assertIn("CAST", postgresql.error_expr("1"))
        self.assertIn("CTXSYS", oracle.error_expr("1"))

        for dialect in all_dialects():
            self.assertTrue(dialect.keywords())
            self.assertIsInstance(dialect.functions(), list)
            self.assertTrue(dialect.functions())
            self.assertTrue(dialect.injection_groups())
            self.assertTrue(dialect.reference_items())
            self.assertTrue(dialect.metadata_queries())

    def test_equivalent_function_and_version_keywords(self) -> None:
        mysql = get_dialect("mysql")
        postgresql = get_dialect("postgresql")
        self.assertEqual(mysql.equivalent_function("GROUP_CONCAT"), "GROUP_CONCAT")
        self.assertEqual(postgresql.equivalent_function("GROUP_CONCAT"), "STRING_AGG")
        self.assertEqual(get_dialect("mssql").equivalent_function("SLEEP"), "WAITFOR DELAY")
        self.assertEqual(get_dialect("oracle").equivalent_function("STRING_AGG"), "LISTAGG")
        self.assertEqual(get_dialect("sqlite").equivalent_function("SLEEP"), "RANDOMBLOB")
        self.assertIn("INFORMATION_SCHEMA", mysql.keywords())
        self.assertIn("@@version", mysql.keywords())
        self.assertIn("SELECT", get_dialect("mysql").keywords())


class AdapterTests(PresetTestCase):
    def test_time_delay_cross_dialect(self) -> None:
        mssql = get_dialect("mssql")
        issues = analyze("' AND SLEEP(5)-- -", mssql)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].feature, "time_delay")
        self.assertEqual(issues[0].replacement.text, "WAITFOR DELAY '0:0:5'")
        self.assertIn("当前方言 MSSQL 不支持", issues[0].message)
        self.assertEqual(
            apply_replacements("' AND SLEEP(5)-- -", issues),
            "' AND WAITFOR DELAY '0:0:5'-- -",
        )

        # An unfinished call must still produce a warning and a rewrite.
        incomplete = analyze("SLEEP(", mssql)
        self.assertTrue(incomplete)
        self.assertEqual(
            apply_replacements("SLEEP(", incomplete),
            "WAITFOR DELAY '0:0:5'",
        )

        mysql = get_dialect("mysql")
        waitfor = "WAITFOR DELAY '0:0:5'"
        issues = analyze(waitfor, mysql)
        self.assertTrue(issues)
        self.assertEqual(apply_replacements(waitfor, issues), "SLEEP(5)")

    def test_sqlite_heavy_query_and_version_adaptation(self) -> None:
        sqlite = get_dialect("sqlite")
        issues = analyze("SLEEP(5)", sqlite)
        self.assertEqual(issues[0].feature, "time_delay")
        self.assertEqual(
            apply_replacements("SLEEP(5)", issues),
            "randomblob(50000000)",
        )
        self.assertIn("SQLite", issues[0].message)

        issues = analyze("randomblob(50000000)", get_dialect("mysql"))
        self.assertEqual(issues[0].replacement.text, "SLEEP(5)")

        text = "sqlite_version()"
        issues = analyze(text, get_dialect("mssql"))
        self.assertEqual(issues[0].feature, "version")
        self.assertEqual(apply_replacements(text, issues), "@@version")

        # Small randomblob calls are ordinary data generation, not delays.
        self.assertFalse(analyze("randomblob(16)", sqlite))

    def test_version_query_cross_dialect(self) -> None:
        postgresql = get_dialect("postgresql")
        text = "' UNION SELECT @@version-- -"
        issues = analyze(text, postgresql)
        self.assertEqual(issues[0].feature, "version")
        self.assertEqual(
            apply_replacements(text, issues),
            "' UNION SELECT version()-- -",
        )

        oracle = get_dialect("oracle")
        issues = analyze(text, oracle)
        self.assertEqual(
            apply_replacements(text, issues),
            "' UNION SELECT banner FROM v$version-- -",
        )

        # Oracle's version query is a SELECT fragment; inside an expression it
        # must be rewritten as a scalar subquery.
        cast_text = "CAST(version() AS int)"
        issues = analyze(cast_text, oracle)
        self.assertEqual(
            apply_replacements(cast_text, issues),
            "CAST((SELECT banner FROM v$version) AS int)",
        )

    def test_function_template_adaptation(self) -> None:
        postgresql = get_dialect("postgresql")
        source = "GROUP_CONCAT(x SEPARATOR ',')"
        issues = analyze(source, postgresql)
        self.assertTrue(issues)
        self.assertEqual(
            apply_replacements(source, issues),
            "STRING_AGG(x, ',')",
        )

        mssql = get_dialect("mssql")
        issues = analyze("IFNULL(GROUP_CONCAT(x SEPARATOR ','), 'none')", mssql)
        self.assertEqual(
            apply_replacements("IFNULL(GROUP_CONCAT(x SEPARATOR ','), 'none')", issues),
            "ISNULL(STRING_AGG(x, ','), 'none')",
        )

        oracle = get_dialect("oracle")
        source = "GROUP_CONCAT(x SEPARATOR ',')"
        issues = analyze(source, oracle)
        adapted = apply_replacements(source, issues)
        self.assertIn("LISTAGG(x, ',') WITHIN GROUP (ORDER BY {order})", adapted)

    def test_distinctive_error_function_adaptation(self) -> None:
        oracle = get_dialect("oracle")
        source = "EXTRACTVALUE(1, CONCAT(0x7e, @@version))"
        issues = analyze(source, oracle)
        adapted = apply_replacements(source, issues)
        self.assertIn("CTXSYS.DRITHSX.SN", adapted)
        self.assertIn("banner", adapted)

        mysql = get_dialect("mysql")
        source = "CTXSYS.DRITHSX.SN(1, (SELECT banner FROM v$version))"
        issues = analyze(source, mysql)
        adapted = apply_replacements(source, issues)
        self.assertIn("EXTRACTVALUE", adapted)

    def test_no_false_positive_for_normal_cast(self) -> None:
        for dialect_name in DIALECT_ORDER:
            issues = analyze("CAST(1 AS int)", get_dialect(dialect_name))
            self.assertFalse(
                [issue for issue in issues if issue.feature == "error_based"],
                dialect_name,
            )

    def test_adapt_text_roundtrip_and_prefix_suggestions(self) -> None:
        mssql = get_dialect("mssql")
        adapted, issues = adapt_text("SLEEP(5)", mssql)
        self.assertEqual(adapted, "WAITFOR DELAY '0:0:5'")
        self.assertTrue(issues)

        suggestions = foreign_prefix_suggestions("SLEEP", mssql)
        self.assertEqual(suggestions[0].insert, "WAITFOR DELAY '0:0:5'")
        self.assertNotIn("SLEEP(", [item.insert for item in suggestions])
        group = foreign_prefix_suggestions("GROUP", get_dialect("postgresql"))
        self.assertEqual(group[0].label, "STRING_AGG")


class CompletionTests(PresetTestCase):
    def test_keyword_and_dialect_filtered_functions(self) -> None:
        engine = CompletionEngine()
        mysql = get_dialect("mysql")
        mssql = get_dialect("mssql")
        postgresql = get_dialect("postgresql")

        candidates = engine.candidates("SEL", 3, mysql)
        self.assertEqual(candidates[0].label, "SELECT")
        self.assertEqual(candidates[0].kind, "keyword")
        self.assertEqual(
            engine.candidates("SELECT", 6, mysql), []
        )

        mssql_sleep = engine.candidates("SLEEP", 5, mssql)
        self.assertTrue(mssql_sleep)
        self.assertTrue(all(candidate.label != "SLEEP" for candidate in mssql_sleep))
        self.assertIn("WAITFOR DELAY", mssql_sleep[0].label)

        pg_group = engine.candidates("GROUP", 5, postgresql)
        labels = [candidate.label for candidate in pg_group]
        self.assertIn("STRING_AGG", labels)
        self.assertNotIn("GROUP_CONCAT", labels)

        mysql_group = engine.candidates("GROUP", 5, mysql)
        self.assertIn("GROUP_CONCAT", [candidate.label for candidate in mysql_group])

    def test_incomplete_call_and_snippet_candidates(self) -> None:
        engine = CompletionEngine()
        mssql = get_dialect("mssql")
        candidates = engine.candidates("SLEEP(", 6, mssql)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].kind, "conversion")
        self.assertEqual(candidates[0].replace_start, 0)
        self.assertEqual(candidates[0].replace_end, 6)
        self.assertEqual(candidates[0].insert, "WAITFOR DELAY '0:0:5'")

        mysql = get_dialect("mysql")
        snippets = engine.candidates("' OR", 4, mysql)
        self.assertTrue(any(candidate.kind == "snippet" for candidate in snippets))
        self.assertTrue(any(candidate.insert == "' OR '1'='1'-- -" for candidate in snippets))


class LoaderTests(PresetTestCase):
    def test_yaml_subset_parser(self) -> None:
        parsed = load_yaml(
            textwrap.dedent(
                """
                # comment
                key: "value # not a comment"
                list: [a, "b, c", 3]
                nested:
                  - name: first
                    flag: true
                  - name: second
                """
            )
        )
        self.assertEqual(parsed["key"], "value # not a comment")
        self.assertEqual(parsed["list"], ["a", "b, c", 3])
        self.assertEqual(parsed["nested"][0], {"name": "first", "flag": True})
        self.assertEqual(parsed["nested"][1], {"name": "second"})

    def test_project_and_user_layers_and_overrides(self) -> None:
        project_presets = self.project / "presets"
        project_presets.mkdir()
        (project_presets / "presets.yaml").write_text(
            textwrap.dedent(
                """
                mysql:
                  "自定义探测":
                    - "' AND 123=123-- -"
                  "时间盲注":
                    - "' OR SLEEP(7)-- -"
                """
            ),
            encoding="utf-8",
        )
        (project_presets / "functions.yaml").write_text(
            textwrap.dedent(
                """
                - name: "GROUP_CONCAT"
                  category: "aggregate"
                  dialect: "mysql"
                  signature: "PROJECT_OVERRIDE(expr)"
                  template: "PROJECT_OVERRIDE({expr})"
                  aliases: ["project_override"]
                  description: "project override"
                  injection_use: "override"
                  equivalent:
                    postgresql: "STRING_AGG"
                - name: "PROJECT_FN"
                  category: "hash"
                  dialect: "mysql"
                  signature: "PROJECT_FN(expr)"
                  template: "PROJECT_FN({expr})"
                  aliases: ["project_fn"]
                  description: "project function"
                  injection_use: "test"
                  equivalent:
                    postgresql: "MD5"
                """
            ),
            encoding="utf-8",
        )
        (self.user / "presets.yaml").write_text(
            textwrap.dedent(
                """
                mysql:
                  "时间盲注":
                    replace: true
                    fragments:
                      - "' AND SLEEP(9)-- -"
                  "用户自定义":
                    - "' AND 456=456-- -"
                """
            ),
            encoding="utf-8",
        )
        (self.user / "functions.yaml").write_text(
            textwrap.dedent(
                """
                - name: "GROUP_CONCAT"
                  category: "aggregate"
                  dialect: "mysql"
                  signature: "USER_OVERRIDE(expr)"
                  template: "USER_OVERRIDE({expr})"
                  aliases: ["user_override"]
                  description: "user override"
                  injection_use: "override"
                  equivalent:
                    postgresql: "STRING_AGG"
                - name: "USER_FN"
                  category: "regex"
                  dialect: "mysql"
                  signature: "USER_FN(expr)"
                  template: "USER_FN({expr})"
                  aliases: ["user_fn"]
                  description: "user function"
                  injection_use: "test"
                  equivalent:
                    postgresql: "MD5"
                """
            ),
            encoding="utf-8",
        )
        store = load_preset_store(project_dir=self.project, user_dir=self.user)
        self.assertFalse(store.issues, [str(issue) for issue in store.issues])

        groups = store.injection_groups("mysql")
        self.assertEqual(groups["自定义探测"], ["' AND 123=123-- -"])
        self.assertEqual(groups["用户自定义"], ["' AND 456=456-- -"])
        self.assertEqual(groups["时间盲注"], ["' AND SLEEP(9)-- -"])

        functions = {preset.name: preset for preset in store.functions_for("mysql")}
        self.assertIn("PROJECT_FN", functions)
        self.assertIn("USER_FN", functions)
        self.assertEqual(functions["GROUP_CONCAT"].template, "USER_OVERRIDE({expr})")
        self.assertEqual(functions["GROUP_CONCAT"].description, "user override")

    def test_project_presets_directory_loads_extra_yaml_files(self) -> None:
        project_presets = self.project / "presets"
        project_presets.mkdir()
        (project_presets / "extra-team-fragments.yml").write_text(
            textwrap.dedent(
                """
                mysql:
                  "团队额外":
                    - "' AND 8080=8080-- -"
                """
            ),
            encoding="utf-8",
        )
        store = load_preset_store(project_dir=self.project, user_dir=self.user)
        self.assertFalse(store.issues, [str(issue) for issue in store.issues])
        self.assertIn(
            "' AND 8080=8080-- -",
            store.injection_groups("mysql")["团队额外"],
        )

    def test_invalid_custom_preset_is_reported_without_losing_builtins(self) -> None:
        (self.user / "functions.yaml").write_text(
            textwrap.dedent(
                """
                - name: "BROKEN"
                  category: "string"
                  dialect: "mysql"
                  signature: "BROKEN()"
                  template: "BROKEN()"
                  aliases: ["broken"]
                  equivalent:
                    oracle: "BROKEN"
                """
            ),
            encoding="utf-8",
        )
        store = load_preset_store(
            project_dir=self.project,
            user_dir=self.user,
        )
        # BROKEN lacks description/injection_use but those are optional in the
        # loader; required fields are all present, so it loads.  A genuinely
        # invalid file is checked next.
        functions = {preset.name: preset for preset in store.functions_for("mysql")}
        self.assertIn("BROKEN", functions)
        self.assertIn("SELECT", get_dialect("mysql").keywords())

        (self.user / "presets.yaml").write_text(
            "mysql: [not, a, mapping]\n", encoding="utf-8"
        )
        store = load_preset_store(project_dir=self.project, user_dir=self.user)
        self.assertTrue(store.issues)


class WafTests(PresetTestCase):
    def test_profiles_never_modify_input_and_chain_custom_rules(self) -> None:
        profiles = {profile.name: profile for profile in self.store.waf_profiles}
        source = "SELECT * FROM users WHERE id = 1"
        profile = profiles["space_comment"]
        custom = build_custom_rule("users", "accounts")
        result = apply_waf(source, profile, [custom])
        self.assertEqual(source, "SELECT * FROM users WHERE id = 1")
        self.assertEqual(
            result,
            "SELECT/**/*/**/FROM/**/accounts/**/WHERE/**/id/**/=/**/1",
        )
        self.assertEqual(
            apply_waf("SEL", profile), "SEL"
        )  # no spaces, unchanged
        self.assertEqual(
            apply_waf("a b", profiles["space_plus"]), "a+b"
        )
        self.assertEqual(
            apply_waf("a b", profiles["space_tab"]), "a%09b"
        )

    def test_custom_regex_rule_validation(self) -> None:
        rule = build_custom_rule(r"\bSELECT\b", "SEL/**/ECT", is_regex=True)
        self.assertEqual(
            apply_waf("SELECT 1", None, [rule]), "SEL/**/ECT 1"
        )
        rule = build_custom_rule(r"\s+", " ", is_regex=True)
        self.assertEqual(apply_waf("a\t\n b", None, [rule]), "a b")
        with self.assertRaises(WafDataError):
            build_custom_rule("", "x", is_regex=False)
        with self.assertRaises(WafDataError):
            build_custom_rule("(", "x", is_regex=True)
        with self.assertRaises(WafDataError):
            build_custom_rule("a", "\9", is_regex=True)

    def test_waf_profile_loading_and_override(self) -> None:
        project_presets = self.project / "presets"
        project_presets.mkdir()
        (project_presets / "waf.yaml").write_text(
            textwrap.dedent(
                """
                - name: "space_comment"
                  title: "项目覆盖"
                  description: "project override"
                  rules:
                    - mode: "literal"
                      pattern: " "
                      replacement: "_"
                - name: "project_waf"
                  title: "项目自定义"
                  description: "project profile"
                  rules:
                    - mode: "literal"
                      pattern: "UNION"
                      replacement: "UnIoN"
                """
            ),
            encoding="utf-8",
        )
        (self.user / "waf.yaml").write_text(
            textwrap.dedent(
                """
                profiles:
                  - name: "project_waf"
                    title: "用户覆盖"
                    description: "user override"
                    rules:
                      - mode: "literal"
                        pattern: "SELECT"
                        replacement: "SELECT"
                  - name: "user_waf"
                    title: "用户新增"
                    description: "user profile"
                    rules:
                      - mode: "literal"
                        pattern: " "
                        replacement: "/**/"
                """
            ),
            encoding="utf-8",
        )
        store = load_preset_store(project_dir=self.project, user_dir=self.user)
        self.assertFalse(store.issues, [str(issue) for issue in store.issues])
        profiles = {profile.name: profile for profile in store.waf_profiles}
        self.assertEqual(profiles["space_comment"].title, "项目覆盖")
        self.assertEqual(profiles["project_waf"].title, "用户覆盖")
        self.assertIn("user_waf", profiles)
        self.assertIn("waf.yaml", [path.name for path in store.loaded_files])

        invalid = parse_waf_file(
            [{"name": "bad", "rules": [{"mode": "regex", "pattern": "("}]}]
        )
        self.assertFalse(invalid[0])
        self.assertTrue(invalid[1])


class PlaceholderTests(PresetTestCase):
    def test_placeholder_spans_and_function_template(self) -> None:
        preset = next(
            function
            for function in get_dialect("mysql").functions()
            if function.name == "GROUP_CONCAT"
        )
        spans = preset.placeholder_spans()
        self.assertEqual([span.name for span in spans], ["expr", "sep"])
        self.assertEqual(
            [preset.template[span.start : span.end] for span in spans],
            ["{expr}", "{sep}"],
        )
        text = "GROUP_CONCAT({expr} SEPARATOR {sep})"
        self.assertEqual(
            [(span.name, span.start, span.end) for span in find_placeholders(text)],
            [("expr", 13, 19), ("sep", 30, 35)],
        )


if __name__ == "__main__":
    unittest.main()
