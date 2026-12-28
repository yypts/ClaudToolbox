"""Primary tree-sitter backend (optional dependency).

The parser is loaded lazily so the application can always start in fallback
mode.  Only manifest/source strings are parsed; target modules are never
imported or executed by this module or by tree-sitter.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from ..core.model import CallSite, FunctionDef, SourceFile
from .base import (
    Assignment,
    BaseParser,
    Branch,
    ClassInfo,
    FileAnalysis,
    line_count,
    lhs_root_names,
    short,
    make_call_id,
    make_function_id,
)
from .fallback_parser import (
    CS_DYNAMIC,
    JAVA_DYNAMIC_SUFFIXES,
    JS_DYNAMIC,
    PHP_DYNAMIC,
    PY_DYNAMIC,
    RB_DYNAMIC,
    FallbackParser,
    MaskedSource,
    _clean_params,
    _decorators_before,
    _split_top_level,
)
from .lang_detect import grammar_name


class TreeSitterUnavailable(RuntimeError):
    pass


@dataclass
class FunctionSpec:
    node: Any
    name: str
    kind: str
    name_node: Any | None
    enclosing_class: str | None
    is_exported: bool
    is_async: bool
    decorators: list[str] = field(default_factory=list)
    params: list[str] = field(default_factory=list)
    body_node: Any | None = None


@dataclass
class FunctionSpanTS:
    definition: FunctionDef
    start_byte: int
    end_byte: int
    synthetic: bool = False


def _node_text(code: bytes, node: Any) -> str:
    if node is None:
        return ""
    return code[node.start_byte : node.end_byte].decode("utf-8", "ignore")


def _walk(node: Any) -> Iterator[Any]:
    yield node
    for child in node.named_children:
        yield from _walk(child)


def _ancestor(node: Any, types: set[str]) -> Any | None:
    current = node.parent
    while current is not None:
        if current.type in types:
            return current
        current = current.parent
    return None


def _has_ancestor(node: Any, types: set[str]) -> bool:
    return _ancestor(node, types) is not None


def _first_named(node: Any, node_types: set[str]) -> Any | None:
    if node is None:
        return None
    for child in node.named_children:
        if child.type in node_types:
            return child
    return None


def _source_line(code: bytes, line: int) -> str:
    lines = code.decode("utf-8", "ignore").splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1]
    return ""


def _header_before_body(code: bytes, node: Any, body: Any | None) -> str:
    if body is not None:
        return code[node.start_byte : body.start_byte].decode("utf-8", "ignore")
    return code[node.start_byte : node.end_byte].decode("utf-8", "ignore")


def _split_call_args(raw: str) -> list[str]:
    """Split call arguments while respecting quotes and nested brackets."""

    parts: list[str] = []
    depth = 0
    start = 0
    quote = ""
    escape = False
    for index, char in enumerate(raw):
        if quote:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == quote:
                quote = ""
            continue
        if char in ("'", '"', "`"):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(raw[start:index].strip())
            start = index + 1
    tail = raw[start:].strip()
    if tail:
        parts.append(tail)
    return [part for part in parts if part]


def _decorators_from_lines(text: str, line: int) -> list[str]:
    lines = text.splitlines()
    result = _decorators_before(lines, line - 1, ("@", "#[", "["))
    return [item.strip() for item in result if item.strip()]


class TreeSitterParser(BaseParser):
    mode = "treesitter"

    def __init__(self) -> None:
        super().__init__({"js", "ts", "py", "php", "java", "go", "rb", "cs", "c", "cpp"})
        self._fallback = FallbackParser()
        self._parser_cls: Any = None
        self._get_parser: Callable[[str], Any] | None = None
        self._get_language: Callable[[str], Any] | None = None
        self._api_error = ""
        self._initialise_api()

    @property
    def name(self) -> str:
        return "tree-sitter structural parser"

    @property
    def api_error(self) -> str:
        return self._api_error

    # --------------------------------------------------------------- API glue
    def _initialise_api(self) -> None:
        try:
            from tree_sitter import Parser  # type: ignore
        except Exception as exc:  # pragma: no cover - optional dependency
            self._api_error = f"tree-sitter 不可用: {exc}"
            raise TreeSitterUnavailable(self._api_error) from exc
        try:
            import tree_sitter_language_pack as pack  # type: ignore
        except Exception as exc:  # pragma: no cover
            self._api_error = f"tree-sitter-language-pack 不可用: {exc}"
            raise TreeSitterUnavailable(self._api_error) from exc
        self._parser_cls = Parser
        if hasattr(pack, "get_parser"):
            self._get_parser = pack.get_parser
        elif hasattr(pack, "get_language"):
            self._get_language = pack.get_language

    @classmethod
    def available(cls) -> tuple[bool, str]:
        try:
            from tree_sitter import Parser  # type: ignore  # noqa: F401
            import tree_sitter_language_pack as pack  # type: ignore
            if not (hasattr(pack, "get_parser") or hasattr(pack, "get_language")):
                return False, "tree-sitter-language-pack API 不可用"
            return True, ""
        except Exception as exc:
            return False, str(exc)

    def _parser_for(self, source_file: SourceFile) -> Any:
        grammar = grammar_name(source_file.path)
        if not grammar:
            raise TreeSitterUnavailable(f"未知语言后缀: {source_file.path}")
        if self._parser_cls is None:
            self._initialise_api()
        try:
            if self._get_parser is not None:
                parser = self._get_parser(grammar)
            else:
                language = self._get_language(grammar)
                parser = self._parser_cls(language)
            return parser
        except Exception as exc:
            raise TreeSitterUnavailable(
                f"tree-sitter 语法库加载失败 ({grammar}): {exc}"
            ) from exc

    # ------------------------------------------------------------------ parse
    def _analyze(self, source_file: SourceFile, text: str) -> FileAnalysis:
        analysis = FileAnalysis(file=source_file)
        code = text.encode("utf-8", "ignore")
        parser = self._parser_for(source_file)
        tree = parser.parse(code)
        root = tree.root_node
        self._collect_errors(root, analysis)
        language = source_file.language
        classes = self._extract_classes(root, code, text, source_file)
        analysis.classes = classes
        spans = self._extract_functions(
            root, code, text, source_file, language, classes
        )
        # Synthetic file-level entry holders.
        if language == "php":
            synthetic = self._synthetic(source_file, "<module>", 1, max(1, line_count(text)))
            spans.append(FunctionSpanTS(synthetic, 0, len(code), synthetic=True))
        elif language == "py":
            main_span = self._python_main(root, code, text, source_file)
            if main_span is not None:
                spans.append(main_span)

        analysis.functions = [span.definition for span in spans]
        self._attach_class_metadata(analysis, classes)
        self._mark_exports(analysis, text)
        # Imports are clause-level metadata; the shared string scanner is used
        # in both modes so module resolution stays consistent.
        self._fallback._extract_imports(analysis, MaskedSource(text, language))
        self._extract_calls(analysis, root, code, text, spans, language)
        self._extract_assignments(analysis, root, code, text, spans, language)
        self._extract_branches(analysis, root, code, text, spans, language)
        return analysis

    def _collect_errors(self, root: Any, analysis: FileAnalysis) -> None:
        for node in _walk(root):
            if node.type == "ERROR" or getattr(node, "is_missing", False):
                if len(analysis.parse_errors) >= 25:
                    return
                line = node.start_point[0] + 1
                analysis.parse_errors.append(f"L{line}: 语法错误节点 {node.type}")
        if getattr(root, "has_error", False) and not analysis.parse_errors:
            analysis.parse_errors.append("解析器报告语法错误")

    # ------------------------------------------------------------- class infos
    def _extract_classes(
        self, root: Any, code: bytes, text: str, source_file: SourceFile
    ) -> list[ClassInfo]:
        language = source_file.language
        specs: list[tuple[Any, str]] = []
        if language in {"js", "ts"}:
            for node in _walk(root):
                if node.type in {"class_declaration", "class_expression"}:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node)))
        elif language == "py":
            for node in _walk(root):
                if node.type == "class_definition":
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node)))
        elif language == "php":
            for node in _walk(root):
                if node.type in {"class_declaration", "interface_declaration", "trait_declaration"}:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node)))
        elif language == "java":
            for node in _walk(root):
                if node.type in {
                    "class_declaration",
                    "interface_declaration",
                    "enum_declaration",
                    "record_declaration",
                }:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node)))
        elif language == "cs":
            for node in _walk(root):
                if node.type in {
                    "class_declaration",
                    "interface_declaration",
                    "struct_declaration",
                    "record_declaration",
                }:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node)))
        elif language == "rb":
            for node in _walk(root):
                if node.type in {"class", "module"}:
                    name_node = node.child_by_field_name("name") or _first_named(
                        node, {"constant", "scope_resolution"}
                    )
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node).split("::")[-1]))
        elif language in {"c", "cpp"}:
            for node in _walk(root):
                if node.type in {"class_specifier", "struct_specifier"}:
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        specs.append((node, _node_text(code, name_node)))
        infos: list[ClassInfo] = []
        lines = text.splitlines()
        for node, name in specs:
            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1
            # Use the name line for display; attributes may precede the class.
            name_node = node.child_by_field_name("name")
            display_line = (name_node.start_point[0] + 1) if name_node is not None else start_line
            decorators = _decorators_from_lines(text, display_line)
            # Decorators may be siblings of the class (TS/C#) rather than
            # contiguous source lines; the source-line scan above covers the
            # common formatting.
            bases: list[str] = []
            if language in {"js", "ts"}:
                heritage = _first_named(node, {"class_heritage"})
                if heritage is not None:
                    bases = [short(_node_text(code, heritage), 100)]
            elif language == "py":
                args = _first_named(node, {"argument_list"})
                if args is not None:
                    bases = [arg for arg in _split_top_level(_node_text(code, args)[1:-1])]
            elif language in {"java", "cs", "php"}:
                header = _node_text(code, node)
                match = re.search(r"\b(?:extends|implements)\b(.*?)(?:\{|$)", header, re.S)
                if match:
                    bases = [
                        part.strip()
                        for part in re.split(r",|\bimplements\b|\bextends\b", match.group(1))
                        if part.strip()
                    ][:6]
            elif language == "rb":
                superclass = _first_named(node, {"superclass"})
                if superclass is not None:
                    bases = [_node_text(code, superclass).strip()]
            elif language in {"c", "cpp"}:
                base_clause = _first_named(node, {"base_class_clause"})
                if base_clause is not None:
                    bases = [short(_node_text(code, base_clause), 100)]
            infos.append(
                ClassInfo(
                    name=name,
                    qualified_name=name,
                    file=source_file.path,
                    language=language,
                    bases=bases,
                    decorators=decorators,
                    line_start=display_line,
                    line_end=end_line,
                )
            )
        return infos

    # -------------------------------------------------------------- functions
    def _extract_functions(
        self,
        root: Any,
        code: bytes,
        text: str,
        source_file: SourceFile,
        language: str,
        classes: list[ClassInfo],
    ) -> list[FunctionSpanTS]:
        function_node_types: set[str] = set()
        if language in {"js", "ts"}:
            function_node_types = {
                "function_declaration",
                "generator_function_declaration",
                "method_definition",
                "function_expression",
                "arrow_function",
            }
        elif language == "py":
            function_node_types = {"function_definition"}
        elif language == "php":
            function_node_types = {"function_definition", "method_declaration"}
        elif language == "java":
            function_node_types = {"method_declaration", "constructor_declaration"}
        elif language == "go":
            function_node_types = {"function_declaration", "method_declaration"}
        elif language == "rb":
            function_node_types = {"method", "singleton_method"}
        elif language == "cs":
            function_node_types = {
                "method_declaration",
                "constructor_declaration",
            }
        elif language in {"c", "cpp"}:
            function_node_types = {"function_definition"}

        class_types = {
            "js": {"class_declaration", "class_expression"},
            "ts": {"class_declaration", "class_expression"},
            "py": {"class_definition"},
            "php": {"class_declaration", "interface_declaration", "trait_declaration"},
            "java": {
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
            },
            "cs": {
                "class_declaration",
                "interface_declaration",
                "struct_declaration",
                "record_declaration",
            },
            "rb": {"class", "module"},
            "c": {"class_specifier", "struct_specifier"},
            "cpp": {"class_specifier", "struct_specifier"},
        }.get(language, set())

        export_types = {"export_statement", "decorated_definition"}

        specs: list[FunctionSpec] = []
        for node in _walk(root):
            if node.type not in function_node_types:
                continue
            # Python async defs and Java/C# modifiers are represented in text;
            # anonymous callbacks are only kept when named or used as handlers.
            name_node: Any | None = None
            name = ""
            kind = "function"
            context: str | None = None
            if language in {"js", "ts"}:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    name = _node_text(code, name_node)
                elif node.type == "method_definition":
                    name_node = _first_named(
                        node, {"property_identifier", "private_property_identifier"}
                    )
                    name = _node_text(code, name_node) if name_node is not None else ""
                if not name:
                    name, name_node = self._js_context_name(node, code, text)
                if not name:
                    continue
                kind = "arrow_func" if node.type == "arrow_function" else (
                    "method" if node.type == "method_definition" else "function"
                )
                if node.type == "method_definition":
                    header = _node_text(code, node)
                    if re.match(r"\s*(?:static\s+)?get\s+", header):
                        kind = "getter"
                    elif re.match(r"\s*(?:static\s+)?set\s+", header):
                        kind = "setter"
            elif language == "py":
                name_node = node.child_by_field_name("name") or _first_named(
                    node, {"identifier"}
                )
                name = _node_text(code, name_node)
                if not name:
                    continue
                decorated = node.parent if node.parent and node.parent.type == "decorated_definition" else None
                kind = "method" if _has_ancestor(node, class_types) else "function"
            elif language == "php":
                name_node = node.child_by_field_name("name")
                name = _node_text(code, name_node)
                if not name:
                    continue
                kind = "method" if node.type == "method_declaration" else "function"
            elif language == "java":
                name_node = node.child_by_field_name("name")
                name = _node_text(code, name_node)
                if not name:
                    continue
                kind = "method"
            elif language == "go":
                name_node = node.child_by_field_name("name") or _first_named(
                    node, {"field_identifier", "identifier"}
                )
                name = _node_text(code, name_node)
                if not name:
                    continue
                kind = "method" if node.type == "method_declaration" else "function"
            elif language == "rb":
                name_node = node.child_by_field_name("name") or _first_named(
                    node, {"identifier", "setter"}
                )
                name = _node_text(code, name_node)
                if not name:
                    continue
                kind = "method" if _has_ancestor(node, class_types) else "function"
            elif language == "cs":
                name_node = node.child_by_field_name("name")
                name = _node_text(code, name_node)
                if not name:
                    continue
                kind = "method"
            else:  # C / C++
                name_node, params_node = self._c_function_name(node, code)
                if name_node is None:
                    continue
                name = _node_text(code, name_node).split("::")[-1]
                kind = "method" if _has_ancestor(node, class_types) else "function"

            enclosing_class = None
            class_node = _ancestor(node, class_types)
            if class_node is not None:
                class_name_node = class_node.child_by_field_name("name") or _first_named(
                    class_node, {"identifier", "type_identifier", "constant"}
                )
                enclosing_class = (
                    _node_text(code, class_name_node).split("::")[-1]
                    if class_name_node is not None
                    else None
                )
            elif language == "go" and node.type == "method_declaration":
                receiver = node.child_by_field_name("receiver")
                if receiver is not None:
                    type_names = re.findall(r"[A-Za-z_]\w*", _node_text(code, receiver))
                    enclosing_class = type_names[-1] if type_names else None

            name_text = name
            if name.startswith("$"):
                name_text = name.lstrip("$")
            if not name_text:
                continue
            line = (
                name_node.start_point[0] + 1
                if name_node is not None
                else node.start_point[0] + 1
            )
            # Decorators from source lines immediately above the definition.
            decorators: list[str] = []
            if language == "py" and decorated is not None:
                decorators = [
                    _node_text(code, child)
                    for child in decorated.named_children
                    if child.type == "decorator"
                ]
            elif language in {"js", "ts", "java", "php", "cs"}:
                decorators = _decorators_from_lines(text, line)
                if language in {"js", "ts"}:
                    direct_decorators = [
                        _node_text(code, child)
                        for child in node.named_children
                        if child.type == "decorator"
                    ]
                    for item in direct_decorators:
                        if item not in decorators:
                            decorators.append(item)
            params = self._params_for(node, code, language)
            is_async = self._is_async(node, code, language)
            if language == "py":
                is_exported = enclosing_class is None and not name.startswith("_")
            elif language in {"js", "ts"}:
                is_exported = self._js_is_exported(node)
            elif language == "java":
                modifiers = _first_named(node, {"modifiers"})
                mod_text = _node_text(code, modifiers) if modifiers is not None else ""
                is_exported = bool(re.search(r"\bpublic\b", mod_text))
            elif language in {"php", "rb"}:
                is_exported = enclosing_class is None
            elif language == "go":
                is_exported = bool(name[:1].isupper())
            elif language == "cs":
                header_text = _node_text(code, node).split("{", 1)[0]
                is_exported = bool(re.search(r"\bpublic\b", header_text))
            else:
                is_exported = False

            body_node = node.child_by_field_name("body")
            if body_node is None:
                body_node = _first_named(
                    node,
                    {
                        "statement_block",
                        "block",
                        "compound_statement",
                        "body_statement",
                        "declaration_list",
                    },
                )
            specs.append(
                FunctionSpec(
                    node=node,
                    name=name_text,
                    kind=kind,
                    name_node=name_node,
                    enclosing_class=enclosing_class,
                    is_exported=is_exported,
                    is_async=is_async,
                    decorators=decorators,
                    params=params,
                    body_node=body_node,
                )
            )

        # Compute qualified names with nested function/class prefixes.
        spans: list[FunctionSpanTS] = []
        created: list[tuple[FunctionSpec, str, FunctionDef]] = []
        specs.sort(key=lambda spec: (spec.node.start_byte, -spec.node.end_byte))
        for spec in specs:
            parents = [
                (other_name, other.node)
                for other_spec, other_name, _other_fn in created
                for other in [other_spec]
                if other.node.start_byte < spec.node.start_byte
                and spec.node.end_byte <= other.node.end_byte
            ]
            parent_name = None
            if parents:
                parent_name = min(parents, key=lambda pair: pair[1].end_byte - pair[1].start_byte)[0]
            if parent_name:
                qualified = f"{parent_name}.{spec.name}"
            elif spec.enclosing_class:
                qualified = f"{spec.enclosing_class}.{spec.name}"
            else:
                qualified = spec.name
            body = _node_text(code, spec.body_node) if spec.body_node is not None else ""
            definition = FunctionDef(
                id=make_function_id(source_file.path, qualified),
                file=source_file.path,
                language=language,
                name=spec.name,
                qualified_name=qualified,
                kind=spec.kind,
                line_start=spec.name_node.start_point[0] + 1 if spec.name_node is not None else spec.node.start_point[0] + 1,
                line_end=spec.node.end_point[0] + 1,
                params=spec.params,
                decorators=spec.decorators,
                is_exported=spec.is_exported,
                is_async=spec.is_async,
                body_text=body,
                enclosing_class=spec.enclosing_class,
            )
            created.append((spec, qualified, definition))
            spans.append(
                FunctionSpanTS(
                    definition=definition,
                    start_byte=spec.node.start_byte,
                    end_byte=spec.node.end_byte,
                )
            )
        return spans

    # ------------------------------------------------------ language helpers
    def _js_context_name(self, node: Any, code: bytes, text: str) -> tuple[str, Any | None]:
        parent = node.parent
        line = node.start_point[0] + 1
        if parent is None:
            return "", None
        if parent.type == "variable_declarator":
            name_node = parent.child_by_field_name("name")
            if name_node is not None and name_node.type in {"identifier", "property_identifier"}:
                return _node_text(code, name_node), name_node
            if name_node is not None:
                return f"<anonymous@{line}>", name_node
        if parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            if left is not None:
                return _node_text(code, left).split(".")[-1], left
        if parent.type in {"pair", "public_field_definition", "field_definition"}:
            key = parent.child_by_field_name("key") or parent.child_by_field_name("name") or parent.child_by_field_name("property")
            if key is not None:
                return _node_text(code, key), key
        if parent.type == "export_statement":
            return f"<default@{line}>", None
        # Inline route/event callback: synthesize a handler node.
        if parent.type == "arguments":
            call = parent.parent
            if call is not None and call.type in {"call_expression", "new_expression"}:
                callee = call.child_by_field_name("function") or call.child_by_field_name("constructor")
                if callee is not None:
                    simple = _node_text(code, callee).strip().split(".")[-1].strip()
                    if simple in {
                        "get",
                        "post",
                        "put",
                        "patch",
                        "delete",
                        "all",
                        "use",
                        "route",
                        "on",
                        "once",
                        "addEventListener",
                        "addListener",
                        "command",
                        "schedule",
                        "setTimeout",
                        "setInterval",
                    }:
                        return f"<handler@{line}>", None
        return "", None

    def _js_is_exported(self, node: Any) -> bool:
        current = node
        while current is not None:
            if current.type == "export_statement":
                return True
            if current.type in {"class_declaration", "class_expression"}:
                parent = current.parent
                if parent is not None and parent.type == "export_statement":
                    return True
            current = current.parent
        return False

    def _params_for(self, node: Any, code: bytes, language: str) -> list[str]:
        params_node = node.child_by_field_name("parameters")
        if params_node is None:  # C/C++ expose parameters on the declarator
            declarator = node.child_by_field_name("declarator")
            for _ in range(6):
                if declarator is None:
                    break
                if declarator.type == "function_declarator":
                    params_node = declarator.child_by_field_name("parameters") or _first_named(
                        declarator, {"parameter_list"}
                    )
                    break
                declarator = declarator.child_by_field_name("declarator")
        if params_node is None:
            params_node = _first_named(
                node,
                {
                    "formal_parameters",
                    "parameters",
                    "parameter_list",
                    "method_parameters",
                    "lambda_pair",
                },
            )
        if params_node is None:
            return []
        raw = _node_text(code, params_node)
        raw = raw.strip()
        if raw.startswith("(") and raw.endswith(")"):
            raw = raw[1:-1]
        if language in {"c", "cpp"}:
            return _clean_params("cpp", raw)
        # Ruby method parameters can omit parentheses.
        if language == "rb":
            raw = raw.strip("()")
            cleaned = []
            for item in _split_top_level(raw):
                item = item.split("=", 1)[0].strip().lstrip("*&")
                if re.fullmatch(r"[A-Za-z_]\w*", item):
                    cleaned.append(item)
            return cleaned
        if language in {"js", "ts"}:
            return self._clean_ts_params(raw)
        return _clean_params(language, raw)

    def _clean_ts_params(self, raw: str) -> list[str]:
        params: list[str] = []
        for part in _split_top_level(raw):
            part = part.strip()
            if not part:
                continue
            # Constructor parameter properties and decorators.
            part = re.sub(r"@[A-Za-z_$][\w$]*(?:\([^)]*\))?", " ", part).strip()
            part = part.split("=", 1)[0].strip()
            # Remove TS type annotation, keeping destructuring patterns.
            if part.startswith("{"):
                params.append(part)
                continue
            if part.startswith("["):
                params.append(part)
                continue
            simple = re.sub(r"\s*:[^,=]+$", "", part).strip().lstrip(".").removeprefix("...")
            if simple:
                params.append(simple)
        return params

    def _is_async(self, node: Any, code: bytes, language: str) -> bool:
        text = _node_text(code, node)
        if language == "py":
            return bool(re.match(r"\s*async\s+def\b", text))
        if language in {"js", "ts", "cs"}:
            header = text[: text.find("{") if "{" in text else len(text)]
            return bool(re.search(r"\basync\b", header))
        return False

    def _c_function_name(self, node: Any, code: bytes) -> tuple[Any | None, Any | None]:
        declarator = node.child_by_field_name("declarator")
        params_node = None
        for _ in range(8):
            if declarator is None:
                break
            if declarator.type in {"function_declarator", "pointer_declarator", "reference_declarator"}:
                if declarator.type == "function_declarator":
                    params_node = declarator.child_by_field_name("parameters") or _first_named(
                        declarator, {"parameter_list"}
                    )
                next_decl = declarator.child_by_field_name("declarator")
                if next_decl is None:
                    nested = _first_named(
                        declarator, {"function_declarator", "pointer_declarator"}
                    )
                    if nested is not None:
                        declarator = nested
                        continue
                declarator = next_decl
            elif declarator.type in {
                "identifier",
                "field_identifier",
                "qualified_identifier",
                "destructor_name",
                "operator_name",
            }:
                return declarator, params_node
            else:
                child = declarator.child_by_field_name("declarator")
                if child is None:
                    break
                declarator = child
        return None, params_node

    def _python_main(
        self, root: Any, code: bytes, text: str, source_file: SourceFile
    ) -> FunctionSpanTS | None:
        for node in root.named_children:
            if node.type != "if_statement":
                continue
            condition = node.child_by_field_name("condition")
            cond_text = _node_text(code, condition) if condition is not None else ""
            if not re.search(r"__name__\s*==\s*['\"]__main__['\"]", cond_text):
                continue
            line_start = node.start_point[0] + 1
            line_end = node.end_point[0] + 1
            definition = FunctionDef(
                id=make_function_id(source_file.path, "__main__"),
                file=source_file.path,
                language="py",
                name="__main__",
                qualified_name="__main__",
                kind="function",
                line_start=line_start,
                line_end=line_end,
                params=[],
                decorators=[],
                is_exported=False,
                is_async=False,
                body_text=_node_text(code, node),
                is_synthetic=True,
            )
            return FunctionSpanTS(
                definition, node.start_byte, node.end_byte, synthetic=True
            )
        return None

    def _synthetic(
        self, source_file: SourceFile, name: str, start_line: int, end_line: int
    ) -> FunctionDef:
        return FunctionDef(
            id=make_function_id(source_file.path, name),
            file=source_file.path,
            language=source_file.language,
            name=name,
            qualified_name=name,
            kind="script",
            line_start=start_line,
            line_end=end_line,
            params=[],
            decorators=[],
            is_exported=False,
            is_async=False,
            body_text="",
            is_synthetic=True,
        )

    def _attach_class_metadata(
        self, analysis: FileAnalysis, classes: list[ClassInfo]
    ) -> None:
        for function in analysis.functions:
            if not function.enclosing_class:
                continue
            info = next(
                (
                    item
                    for item in classes
                    if item.name == function.enclosing_class
                    and item.line_start <= function.line_start <= item.line_end
                ),
                None,
            )
            if info:
                function.class_decorators = list(info.decorators)
                function.class_bases = list(info.bases)

    def _mark_exports(self, analysis: FileAnalysis, text: str) -> None:
        if analysis.file.language not in {"js", "ts"}:
            return
        exported_names = set(
            re.findall(
                r"\b(?:module\.exports|exports)\s*\.\s*([A-Za-z_$][\w$]*)", text
            )
        )
        destructured = re.search(r"module\.exports\s*=\s*\{([^}]*)\}", text)
        if destructured:
            exported_names.update(
                re.findall(r"[A-Za-z_$][\w$]*", destructured.group(1))
            )
        for function in analysis.functions:
            if function.name in exported_names or function.qualified_name in exported_names:
                function.is_exported = True

    # ------------------------------------------------------------------ calls
    def _extract_calls(
        self,
        analysis: FileAnalysis,
        root: Any,
        code: bytes,
        text: str,
        spans: list[FunctionSpanTS],
        language: str,
    ) -> None:
        if language in {"c", "cpp"}:
            call_types = {"call_expression"}
        elif language == "py":
            call_types = {"call"}
        elif language == "java":
            call_types = {
                "method_invocation",
                "object_creation_expression",
                "explicit_constructor_invocation",
            }
        elif language == "php":
            call_types = {
                "function_call_expression",
                "member_call_expression",
                "scoped_call_expression",
                "nullsafe_member_call_expression",
                "object_creation_expression",
            }
        elif language == "rb":
            call_types = {"call", "command_call"}
        elif language == "cs":
            call_types = {"invocation_expression", "object_creation_expression"}
        elif language == "go":
            call_types = {"call_expression"}
        else:
            call_types = {"call_expression", "new_expression"}

        for node in _walk(root):
            if node.type not in call_types:
                continue
            if node.start_byte is None or node.end_byte is None:
                continue
            owner = self._owner(node.start_byte, spans)
            if owner is None:
                continue
            callee_node, explicit_callee, is_new, special_simple = self._callee(
                node, code, language
            )
            expression = explicit_callee
            if not expression:
                expression = _node_text(code, callee_node).strip() if callee_node is not None else ""
            expression = re.sub(r"\s+", "", expression)
            if not expression:
                # Ruby call nodes have no function field; derive from text.
                if language == "rb":
                    raw = _node_text(code, node)
                    expression = raw.split("(", 1)[0].strip()
                if not expression:
                    continue
            simple = special_simple or self._simple(expression, language)
            if simple in {"require", "import"} and node.type in {"call_expression", "new_expression"}:
                args_node = node.child_by_field_name("arguments") or _first_named(
                    node, {"arguments", "argument_list"}
                )
                args_raw = _node_text(code, args_node) if args_node is not None else ""
                if re.search(r"^\s*\(\s*['\"]", args_raw):
                    continue
            dynamic = self._dynamic(expression, simple, language, callee_node, node)
            if node.type in {"object_creation_expression", "new_expression"}:
                is_new = True
            receiver, dispatch = self._receiver(expression, language)
            if language == "java" and node.type == "method_invocation":
                obj = node.child_by_field_name("object")
                if obj is not None:
                    receiver = _node_text(code, obj).strip()
                    name_node = node.child_by_field_name("name")
                    if name_node is not None:
                        simple = _node_text(code, name_node)
                        expression = f"{receiver}.{simple}"
                    dispatch = "this" if receiver in {"this", "super"} else "member"
            if language == "php" and node.type == "member_call_expression":
                obj = node.child_by_field_name("object")
                name_node = node.child_by_field_name("name")
                if obj is not None and name_node is not None:
                    receiver = _node_text(code, obj).strip()
                    simple = _node_text(code, name_node)
                    expression = f"{receiver}->{simple}"
                    dispatch = "this" if receiver == "$this" else "member"
            if language == "php" and node.type == "scoped_call_expression":
                names = [
                    _node_text(code, child)
                    for child in node.named_children
                    if child.type in {"name", "qualified_name"}
                ]
                if len(names) >= 2:
                    simple = names[-1]
                    receiver = names[0]
                    expression = f"{receiver}::{simple}"
                    dispatch = "static"
            args_node = node.child_by_field_name("arguments") or _first_named(
                node,
                {
                    "arguments",
                    "argument_list",
                    "argument_list",
                    "argument_list",
                },
            )
            if args_node is None:
                # Ruby call arguments are a named child with type argument_list.
                args_node = _first_named(node, {"argument_list"})
            if args_node is None:
                args: list[str] = []
            else:
                raw_args = _node_text(code, args_node)
                if raw_args.startswith(("(", "[")):
                    raw_args = raw_args[1:-1]
                args = _split_call_args(raw_args)
            line = node.start_point[0] + 1
            col = node.start_point[1]
            call = CallSite(
                id=make_call_id(analysis.file.path, line, node.start_byte, expression),
                caller=owner.definition.id,
                callee_name=expression,
                callee_resolved=None,
                file=analysis.file.path,
                line=line,
                args_summary=short(", ".join(args), 160),
                is_dynamic=dynamic,
                resolution_note="dynamic call" if dynamic else "",
                args=args,
                receiver=receiver,
                callee_simple=simple,
                expression=expression,
                is_new=is_new,
                dispatch=dispatch,
                col=node.start_byte,
            )
            analysis.calls.append(call)

    def _callee(
        self, node: Any, code: bytes, language: str
    ) -> tuple[Any | None, str, bool, str]:
        if language in {"js", "ts"}:
            if node.type == "new_expression":
                callee = node.child_by_field_name("constructor")
                return callee, _node_text(code, callee), True, ""
            callee = node.child_by_field_name("function")
            return callee, _node_text(code, callee), False, ""
        if language == "py":
            callee = node.child_by_field_name("function")
            return callee, _node_text(code, callee), False, ""
        if language == "php":
            if node.type in {"function_call_expression"}:
                callee = node.child_by_field_name("function")
                return callee, _node_text(code, callee), False, ""
            if node.type in {"member_call_expression", "nullsafe_member_call_expression"}:
                obj = node.child_by_field_name("object")
                name = node.child_by_field_name("name")
                receiver = _node_text(code, obj).strip()
                simple = _node_text(code, name)
                return name, f"{receiver}->{simple}", False, ""
            if node.type == "scoped_call_expression":
                names = [
                    _node_text(code, child)
                    for child in node.named_children
                    if child.type in {"name", "qualified_name"}
                ]
                if len(names) >= 2:
                    return None, f"{names[0]}::{names[-1]}", False, ""
                return None, "::".join(names), False, ""
            if node.type == "object_creation_expression":
                type_node = node.child_by_field_name("type")
                return type_node, _node_text(code, type_node), True, ""
        if language == "java":
            if node.type == "method_invocation":
                name = node.child_by_field_name("name")
                obj = node.child_by_field_name("object")
                simple = _node_text(code, name)
                if obj is not None:
                    return name, f"{_node_text(code, obj)}.{simple}", False, simple
                return name, simple, False, simple
            if node.type in {"object_creation_expression", "explicit_constructor_invocation"}:
                type_node = node.child_by_field_name("type")
                text = _node_text(code, type_node)
                return type_node, text, True, ""
        if language == "go":
            callee = node.child_by_field_name("function")
            return callee, _node_text(code, callee), False, ""
        if language == "rb":
            raw = _node_text(code, node)
            prefix = raw.split("(", 1)[0].strip()
            # `HTTP.get(a)` / `obj.send(a)`; no explicit callee node is exposed.
            return None, prefix, False, ""
        if language == "cs":
            callee = node.child_by_field_name("function")
            if callee is not None:
                return callee, _node_text(code, callee), False, ""
            type_node = node.child_by_field_name("type")
            return type_node, _node_text(code, type_node), node.type == "object_creation_expression", ""
        if language in {"c", "cpp"}:
            callee = node.child_by_field_name("function")
            return callee, _node_text(code, callee), False, ""
        return None, "", False, ""

    def _simple(self, expression: str, language: str) -> str:
        if language == "php":
            text = expression.rsplit("->", 1)[-1]
            text = text.rsplit("::", 1)[-1]
            return text.lstrip("$").split("\\")[-1]
        if "::" in expression:
            return expression.rsplit("::", 1)[-1]
        return expression.rsplit(".", 1)[-1].lstrip("$")

    def _receiver(self, expression: str, language: str) -> tuple[str, str]:
        if "->" in expression:
            receiver, _sep, _name = expression.rpartition("->")
            return receiver, ("this" if receiver == "$this" else "member")
        if "::" in expression:
            receiver, _sep, _name = expression.rpartition("::")
            return receiver, "static"
        if "." in expression:
            receiver, _sep, _name = expression.rpartition(".")
            if receiver in {"this", "$this"}:
                return receiver, "this"
            if receiver in {"self", "cls"}:
                return receiver, "self"
            if receiver == "super":
                return receiver, "super"
            return receiver, "member"
        return "", "plain"

    def _dynamic(
        self,
        expression: str,
        simple: str,
        language: str,
        callee_node: Any,
        node: Any,
    ) -> bool:
        if language in {"js", "ts"}:
            if simple in JS_DYNAMIC or simple == "eval":
                return True
            if callee_node is not None and callee_node.type not in {
                "identifier",
                "member_expression",
                "property_identifier",
            }:
                return True
            return "[" in expression and "]" in expression
        if language == "py":
            return simple in PY_DYNAMIC or (callee_node is not None and callee_node.type == "call")
        if language == "php":
            return simple in PHP_DYNAMIC or (
                callee_node is not None and callee_node.type in {"variable_name", "dynamic_variable_name"}
            )
        if language == "java":
            return simple == "invoke" or any(expression.endswith(suffix) for suffix in JAVA_DYNAMIC_SUFFIXES)
        if language == "rb":
            return simple in RB_DYNAMIC or simple.endswith("_eval")
        if language == "cs":
            return simple in CS_DYNAMIC
        return False

    def _owner(self, position: int, spans: list[FunctionSpanTS]) -> FunctionSpanTS | None:
        candidates = [
            span for span in spans if span.start_byte <= position < span.end_byte
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda span: (span.end_byte - span.start_byte, span.synthetic))
        return candidates[0]

    # --------------------------------------------------------- assignments
    def _extract_assignments(
        self,
        analysis: FileAnalysis,
        root: Any,
        code: bytes,
        text: str,
        spans: list[FunctionSpanTS],
        language: str,
    ) -> None:
        node_types: set[str] = set()
        if language in {"js", "ts"}:
            node_types = {"variable_declarator", "assignment_expression"}
        elif language == "py":
            node_types = {"assignment", "augmented_assignment", "named_expression"}
        elif language == "php":
            node_types = {"assignment_expression", "augmented_assignment_expression"}
        elif language == "java":
            node_types = {"variable_declarator", "assignment_expression"}
        elif language == "go":
            node_types = {"short_var_declaration", "assignment_statement", "var_spec"}
        elif language in {"cs", "rb", "c", "cpp"}:
            # Secondary languages use the shared conservative line scanner.
            self._fallback._extract_assignments(analysis, MaskedSource(text, language))
            return
        for node in _walk(root):
            if node.type not in node_types:
                continue
            owner = self._owner(node.start_byte, spans)
            if owner is None:
                continue
            lhs_node = node.child_by_field_name("left") or node.child_by_field_name("name")
            rhs_node = node.child_by_field_name("right") or node.child_by_field_name("value")
            if lhs_node is None or rhs_node is None:
                continue
            lhs = _node_text(code, lhs_node).strip()
            if not lhs:
                continue
            if language in {"js", "ts"} and re.match(r"(?:module\.exports|exports)\b", lhs):
                continue
            rhs = _node_text(code, rhs_node).strip()
            if not rhs:
                continue
            if len(lhs) > 240:
                lhs = lhs[:240]
            if len(rhs) > 2000:
                rhs = rhs[:2000]
            analysis.assignments.append(
                Assignment(
                    function_id=owner.definition.id,
                    lhs=lhs,
                    rhs=rhs,
                    line=node.start_point[0] + 1,
                    text=short(_node_text(code, node), 500),
                    statement=short(_node_text(code, node), 500),
                    lhs_names=lhs_root_names(lhs),
                )
            )

    # ------------------------------------------------------------- branches
    def _extract_branches(
        self,
        analysis: FileAnalysis,
        root: Any,
        code: bytes,
        text: str,
        spans: list[FunctionSpanTS],
        language: str,
    ) -> None:
        mapping: dict[str, str] = {}
        if language in {"js", "ts"}:
            mapping = {
                "if_statement": "if",
                "switch_statement": "switch",
                "try_statement": "try",
                "catch_clause": "catch",
            }
        elif language == "py":
            mapping = {
                "if_statement": "if",
                "match_statement": "match",
                "try_statement": "try",
                "except_clause": "except",
            }
        elif language == "php":
            mapping = {
                "if_statement": "if",
                "switch_statement": "switch",
                "try_statement": "try",
                "catch_clause": "catch",
            }
        elif language == "java":
            mapping = {
                "if_statement": "if",
                "switch_statement": "switch",
                "switch_expression": "switch",
                "try_statement": "try",
                "try_with_resources_statement": "try",
                "catch_clause": "catch",
            }
        elif language == "go":
            mapping = {
                "if_statement": "if",
                "expression_switch_statement": "switch",
                "type_switch_statement": "switch",
                "select_statement": "select",
            }
        elif language == "cs":
            mapping = {
                "if_statement": "if",
                "switch_statement": "switch",
                "try_statement": "try",
                "catch_clause": "catch",
            }
        elif language in {"c", "cpp"}:
            mapping = {
                "if_statement": "if",
                "switch_statement": "switch",
                "try_statement": "try",
                "catch_clause": "catch",
            }
        elif language == "rb":
            mapping = {"if": "if", "unless": "unless", "case": "switch"}
        if not mapping:
            return
        for node in _walk(root):
            if node.type not in mapping:
                continue
            owner = self._owner(node.start_byte, spans)
            if owner is None:
                continue
            kind = mapping[node.type]
            line_start = node.start_point[0] + 1
            line_end = node.end_point[0] + 1
            header = _source_line(code, line_start).strip()
            condition = header or kind
            # Prefer the AST condition over the first physical line: this
            # keeps summaries compact for one-line functions and multiline
            # conditions, while still reflecting the branch that was parsed.
            cond_node = node.child_by_field_name("condition")
            if cond_node is None and node.type in {"match_statement"}:
                cond_node = node.child_by_field_name("subject")
            if cond_node is not None and kind not in {"try", "catch", "except"}:
                cond_text = re.sub(r"\s+", " ", _node_text(code, cond_node)).strip()
                if cond_text:
                    condition = f"{kind} {cond_text}"
            else:
                # Strip a trailing block opener from common brace languages.
                condition = re.sub(r"\s*\{\s*$", "", condition)
                if language == "py" and condition.endswith(":"):
                    condition = condition[:-1].rstrip()
            is_exception = kind in {"try", "catch", "except"}
            analysis.branches.append(
                Branch(
                    function_id=owner.definition.id,
                    kind=kind,
                    condition=short(condition, 240),
                    line_start=line_start,
                    line_end=line_end,
                    text=short(header, 240),
                    is_exception=is_exception,
                )
            )
