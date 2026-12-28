"""Pure-Python, string-only structural parser used when tree-sitter is absent.

It recognises functions, classes, calls, imports, assignments and branch blocks
with a small masker (comments/strings), balanced-bracket matching and regexes.
The result is intentionally conservative: nested named functions and complex
syntax are skipped or attributed to their enclosing function.  Accuracy is
lower than the tree-sitter backend; the UI labels this mode clearly.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field

from ..core.model import CallSite, FunctionDef, SourceFile
from .base import (
    Assignment,
    BaseParser,
    Branch,
    ClassInfo,
    FileAnalysis,
    IDENTIFIER_RE,
    ImportBinding,
    lhs_root_names,
    line_count,
    make_call_id,
    make_function_id,
    short,
)

CONTROL_WORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "with",
    "return",
    "function",
    "def",
    "class",
    "new",
    "delete",
    "throw",
    "typeof",
    "instanceof",
    "sizeof",
    "case",
    "do",
    "try",
    "else",
    "elif",
    "elsif",
    "unless",
    "until",
    "raise",
    "assert",
    "import",
    "from",
    "require",
    "include",
    "match",
    "select",
    "defer",
    "go",
    "await",
    "yield",
    "print",
    "echo",
    "println",
    "super",
    "this",
    "self",
    "lambda",
    "sizeof",
    "alignof",
    "decltype",
    "static_cast",
    "dynamic_cast",
    "reinterpret_cast",
    "const_cast",
    "catch",
    "when",
    "synchronized",
    "using",
    "lock",
}

JS_DYNAMIC = {"eval", "Function"}
PY_DYNAMIC = {"eval", "exec", "getattr", "globals", "locals", "__import__", "compile"}
PHP_DYNAMIC = {"eval", "call_user_func", "call_user_func_array", "create_function", "assert"}
RB_DYNAMIC = {"eval", "instance_eval", "class_eval", "send", "public_send"}
CS_DYNAMIC = {"Invoke", "GetMethod", "GetType"}
JAVA_DYNAMIC_SUFFIXES = (".invoke", ".getMethod", ".getDeclaredMethod", ".forName")

JAVA_MODIFIERS = (
    "public",
    "private",
    "protected",
    "static",
    "final",
    "abstract",
    "synchronized",
    "native",
    "default",
    "strictfp",
)


@dataclass
class MaskedSource:
    text: str
    language: str
    masked: str = field(default="", init=False)
    pairs: dict[int, int] = field(default_factory=dict, init=False)
    offsets: list[int] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self.masked = _mask(self.text, self.language)
        self.pairs = _bracket_pairs(self.masked)
        self.offsets = _line_offsets(self.text)

    def line_of(self, offset: int) -> int:
        return bisect_right(self.offsets, offset)

    def line_start_offset(self, line: int) -> int:
        if 1 <= line <= len(self.offsets):
            return self.offsets[line - 1]
        return len(self.text)

    def content(self, start: int, end: int) -> str:
        return self.text[start:end]

    def close_for(self, open_index: int) -> int:
        return self.pairs.get(open_index, -1)


@dataclass
class FunctionSpan:
    definition: FunctionDef
    start_char: int
    end_char: int
    header_open: int = -1
    synthetic: bool = False


@dataclass
class ClassRegion:
    info: ClassInfo
    start_char: int
    end_char: int


def _mask(text: str, language: str) -> str:
    """Replace comments and string/template bodies with spaces.

    Newlines and all character positions are preserved, so offsets from the
    masked string remain valid in the original source.
    """

    chars = list(text)
    n = len(text)
    i = 0
    line_comment_slash = language in {"js", "ts", "php", "java", "go", "rb", "cs", "c", "cpp"}
    line_comment_hash = language in {"py", "php", "rb"}
    block_comment = language in {"js", "ts", "php", "java", "cs", "c", "cpp"}
    triple_string = language in {"py"}
    backtick = language in {"js", "ts", "rb"}
    dollar_comment = language == "php"
    regex_literal = language in {"js", "ts"}
    prev_significant = ""

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if chars[k] not in "\r\n":
                chars[k] = " "

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # Line comments.
        if line_comment_slash and ch == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue
        if line_comment_hash and ch == "#":
            # PHP #[...] is an attribute, not a comment.
            if language == "php" and nxt == "[":
                prev_significant = ch
                i += 1
                continue
            j = text.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue
        if dollar_comment and ch == "#" and nxt == "[":
            i += 1
            continue
        # Block comments.
        if block_comment and ch == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            blank(i, j)
            i = j
            continue
        # Python triple quoted strings.
        if triple_string and ch in ("'", '"') and text[i : i + 3] == ch * 3:
            j = text.find(ch * 3, i + 3)
            j = n if j == -1 else j + 3
            blank(i, j)
            i = j
            continue
        # Template/backtick strings.
        if ch == "`" and backtick:
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "`":
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
            continue
        # JavaScript regex literals (rough heuristic to avoid brace noise).
        if regex_literal and ch == "/" and prev_significant in {"", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{"}:
            j = _scan_js_regex(text, i)
            if j > i:
                blank(i, j)
                i = j
                prev_significant = "x"
                continue
        # Regular strings.
        if ch in ("'", '"'):
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == ch:
                    j += 1
                    break
                if text[j] in "\r\n" and not (language == "py" and text[i : i + 3] == ch * 3):
                    # Unterminated or single-line string: stop at newline.
                    break
                j += 1
            blank(i, j)
            i = j
            continue
        if not ch.isspace():
            prev_significant = ch
        i += 1
    return "".join(chars)


def _scan_js_regex(text: str, start: int) -> int:
    j = start + 1
    in_class = False
    while j < len(text) and text[j] not in "\r\n":
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            return j + 1
        j += 1
    return start


def _bracket_pairs(masked: str) -> dict[int, int]:
    pairs: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    opener = {"(": ")", "[": "]", "{": "}"}
    closer = {")": "(", "]": "[", "}": "{"}
    for index, ch in enumerate(masked):
        if ch in opener:
            stack.append((ch, index))
        elif ch in closer:
            expected = closer[ch]
            for pos in range(len(stack) - 1, -1, -1):
                if stack[pos][0] == expected:
                    _open, open_index = stack.pop(pos)
                    pairs[open_index] = index
                    break
    return pairs


def _line_offsets(text: str) -> list[int]:
    offsets = [0]
    for match in re.finditer("\n", text):
        offsets.append(match.end())
    return offsets


def _split_top_level(raw: str, masked: str | None = None) -> list[str]:
    if not raw.strip():
        return []
    source = masked if masked is not None and len(masked) == len(raw) else raw
    parts: list[str] = []
    depth = 0
    start = 0
    for index, ch in enumerate(source):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(raw[start:index].strip())
            start = index + 1
    tail = raw[start:].strip()
    if tail:
        parts.append(tail)
    return [part for part in parts if part]


def _clean_params(language: str, raw: str) -> list[str]:
    result: list[str] = []
    for part in _split_top_level(raw):
        part = part.strip()
        if not part:
            continue
        if language == "js":
            # Drop default and TS type annotations; retain destructuring names.
            part = part.split("=", 1)[0].strip()
            if part.startswith("{"):
                result.append(part)
                continue
            part = re.sub(r"\s*:[^,=]+$", "", part).strip()
            part = part.lstrip(".").strip()
            part = part.removeprefix("...")
            if part:
                result.append(part)
        elif language == "py":
            part = part.split("=", 1)[0].strip()
            part = re.sub(r"\s*:.*$", "", part).strip()
            part = part.lstrip("*").strip()
            if part and part not in {"/", "*"}:
                result.append(part)
        elif language == "php":
            part = part.split("=", 1)[0].strip()
            match = re.search(r"\$([A-Za-z_]\w*)", part)
            if match:
                result.append(match.group(1))
        elif language == "go":
            # Both `name Type` and grouped `a, b Type` forms.
            tokens = part.split()
            if tokens:
                name = tokens[0]
                if re.fullmatch(r"[A-Za-z_]\w*", name):
                    result.append(name)
        else:
            # Java, C#, C/C++, Ruby: the final identifier in the parameter.
            part = part.split("=", 1)[0].strip()
            part = part.lstrip("&*")
            tokens = IDENTIFIER_RE.findall(part)
            if tokens:
                result.append(tokens[-1])
    return result


def _remove_comments(raw: str) -> str:
    return raw.strip()


def _decorators_before(lines: list[str], line_index: int, prefixes: tuple[str, ...]) -> list[str]:
    """Collect contiguous decorator/annotation lines immediately above line.

    ``line_index`` is zero-based.  Multi-line annotations are approximated.
    """

    decorators: list[str] = []
    cursor = line_index - 1
    while cursor >= 0:
        candidate = lines[cursor].strip()
        if not candidate:
            break
        if candidate.startswith(prefixes):
            decorators.append(candidate.rstrip("\\").strip())
            cursor -= 1
            continue
        break
    decorators.reverse()
    return decorators


def _python_block_end(lines: list[str], start_index: int, indent: int) -> int:
    """Return the zero-based last line of an indentation block."""

    last = start_index
    for index in range(start_index + 1, len(lines)):
        raw = lines[index]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        current_indent = len(raw) - len(raw.lstrip(" "))
        if current_indent <= indent:
            break
        last = index
    return last


class FallbackParser(BaseParser):
    mode = "fallback"

    def __init__(self) -> None:
        super().__init__(
            {"js", "ts", "py", "php", "java", "go", "rb", "cs", "c", "cpp"}
        )

    @property
    def name(self) -> str:
        return "fallback structural parser"

    # ------------------------------------------------------------------ main
    def _analyze(self, source_file: SourceFile, text: str) -> FileAnalysis:
        analysis = FileAnalysis(file=source_file)
        language = source_file.language
        masked = MaskedSource(text, language)
        spans: list[FunctionSpan] = []
        classes: list[ClassRegion] = []

        if language in {"js", "ts"}:
            classes = self._classes_js_ts(masked, source_file)
            spans = self._functions_js_ts(masked, source_file, classes)
        elif language == "py":
            classes = self._classes_python(masked, source_file)
            spans = self._functions_python(masked, source_file, classes)
        elif language == "php":
            classes = self._classes_brace(masked, source_file, r"\bclass\b")
            spans = self._functions_php(masked, source_file, classes)
        elif language == "java":
            classes = self._classes_java(masked, source_file)
            spans = self._functions_java(masked, source_file, classes)
        elif language == "go":
            spans = self._functions_go(masked, source_file)
        elif language == "rb":
            classes = self._classes_ruby(masked, source_file)
            spans = self._functions_ruby(masked, source_file, classes)
        elif language == "cs":
            classes = self._classes_brace(masked, source_file, r"\bclass\b")
            spans = self._functions_cs(masked, source_file, classes)
        else:  # c / cpp
            classes = self._classes_c(masked, source_file)
            spans = self._functions_c(masked, source_file)

        # Synthetic PHP file entry and Python __main__ block.
        if language == "php":
            synthetic = self._synthetic_function(
                source_file, "<module>", 1, max(1, line_count(text)), 0, len(text), "script"
            )
            spans.append(FunctionSpan(synthetic, 0, len(text), synthetic=True))
        if language == "py":
            main_span = self._python_main_span(masked, source_file)
            if main_span is not None:
                spans.append(main_span)

        # Fallback explicitly skips nested functions: keep the innermost
        # non-synthetic body?  The spec asks for a conservative parser, so the
        # enclosing function owns nested code and inner named functions are
        # dropped.  Arrows/methods are not nested in practice.
        spans = self._drop_nested_spans(spans)

        analysis.classes = [region.info for region in classes]
        analysis.functions = [span.definition for span in spans]
        # Attach class-level annotations/bases to function definitions.
        self._attach_class_metadata(analysis, classes)

        self._extract_imports(analysis, masked)
        self._extract_calls(analysis, masked, spans)
        self._extract_assignments(analysis, masked)
        self._extract_branches(analysis, masked)
        analysis.parse_errors = list(getattr(self, "_parse_errors", []))
        self._parse_errors = []
        return analysis

    # ------------------------------------------------------------- utilities
    def _new_function(
        self,
        source_file: SourceFile,
        *,
        name: str,
        qualified_name: str,
        kind: str,
        line_start: int,
        line_end: int,
        params: list[str],
        decorators: list[str],
        is_exported: bool,
        is_async: bool,
        body: str,
        enclosing_class: str | None = None,
        is_synthetic: bool = False,
    ) -> FunctionDef:
        return FunctionDef(
            id=make_function_id(source_file.path, qualified_name),
            file=source_file.path,
            language=source_file.language,
            name=name,
            qualified_name=qualified_name,
            kind=kind,
            line_start=line_start,
            line_end=line_end,
            params=params,
            decorators=decorators,
            is_exported=is_exported,
            is_async=is_async,
            body_text=body[:12000],
            enclosing_class=enclosing_class,
            is_synthetic=is_synthetic,
        )

    def _synthetic_function(
        self,
        source_file: SourceFile,
        name: str,
        start_line: int,
        end_line: int,
        start_char: int,
        end_char: int,
        kind: str = "function",
    ) -> FunctionDef:
        body = ""
        return FunctionDef(
            id=make_function_id(source_file.path, name),
            file=source_file.path,
            language=source_file.language,
            name=name,
            qualified_name=name,
            kind=kind,
            line_start=start_line,
            line_end=end_line,
            params=[],
            decorators=[],
            is_exported=False,
            is_async=False,
            body_text=body,
            enclosing_class=None,
            is_synthetic=True,
        )

    def _lines(self, text: str) -> list[str]:
        return text.splitlines()

    def _line_span(
        self, masked: MaskedSource, start_char: int, end_char: int
    ) -> tuple[int, int]:
        start_line = max(1, masked.line_of(start_char))
        end_line = max(1, masked.line_of(max(0, end_char - 1)))
        return start_line, end_line

    def _body_for_pair(self, masked: MaskedSource, open_brace: int) -> tuple[int, int, int, int]:
        close = masked.close_for(open_brace)
        if close < 0:
            close = len(masked.text) - 1
        line_start, line_end = self._line_span(masked, open_brace, close + 1)
        return open_brace, close, line_start, line_end

    def _find_header_body(
        self,
        masked: MaskedSource,
        after_index: int,
        *,
        allow_newline: bool = True,
    ) -> tuple[int, int] | None:
        """Find the brace body after a header; skip abstract declarations."""

        segment = masked.masked[after_index:]
        brace = segment.find("{")
        semi = segment.find(";")
        if brace < 0:
            return None
        if semi >= 0 and semi < brace:
            return None
        if not allow_newline and "\n" in segment[:brace]:
            return None
        open_index = after_index + brace
        close = masked.close_for(open_index)
        if close < 0:
            return None
        if ";" in masked.masked[open_index:close]:
            # A semicolon at the top level of a body is normal C/Java code;
            # this check is only used by callers that need a guard.  Keep it
            # out of the way by returning the body regardless.
            pass
        # Guard against jumping across an unrelated declaration.
        if "function " in masked.masked[after_index:open_index] and masked.language in {"js", "ts"}:
            return None
        return open_index, close

    def _drop_nested_spans(self, spans: list[FunctionSpan]) -> list[FunctionSpan]:
        real = [span for span in spans if not span.synthetic]
        keep: list[FunctionSpan] = []
        for span in spans:
            if span.synthetic:
                keep.append(span)
                continue
            nested = any(
                other is not span
                and other.start_char <= span.start_char
                and span.end_char <= other.end_char
                for other in real
            )
            if not nested:
                keep.append(span)
            else:
                self._note(
                    f"跳过嵌套函数 {span.definition.name} ({span.definition.file}:{span.definition.line_start})"
                )
        keep.sort(key=lambda item: (item.start_char, -item.end_char))
        return keep

    def _note(self, message: str) -> None:
        messages = getattr(self, "_parse_errors", [])
        if message not in messages and len(messages) < 60:
            messages.append(message)
        self._parse_errors = messages

    def _attach_class_metadata(
        self, analysis: FileAnalysis, classes: list[ClassRegion]
    ) -> None:
        by_name = {region.info.name: region.info for region in classes}
        for function in analysis.functions:
            if not function.enclosing_class:
                continue
            info = by_name.get(function.enclosing_class.split(".")[-1])
            if info:
                function.class_decorators = list(info.decorators)
                function.class_bases = list(info.bases)

    def _line_decorators(
        self, lines: list[str], line_number: int, prefixes: tuple[str, ...]
    ) -> list[str]:
        if line_number <= 1:
            return []
        return _decorators_before(lines, line_number - 1, prefixes)

    # ---------------------------------------------------------- class parsers
    def _classes_brace(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        keyword_pattern: str,
    ) -> list[ClassRegion]:
        lines = self._lines(masked.text)
        pattern = re.compile(
            keyword_pattern
            + r"\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$.][\w$.]*))?"
        )
        regions: list[ClassRegion] = []
        for match in pattern.finditer(masked.masked):
            name = match.group(1)
            if name in CONTROL_WORDS:
                continue
            brace = masked.masked.find("{", match.end())
            if brace < 0:
                continue
            close = masked.close_for(brace)
            if close < 0:
                continue
            line_index = masked.line_of(match.start()) - 1
            decorators = _decorators_before(lines, line_index, ("@", "#[", "["))
            start_line, end_line = self._line_span(masked, match.start(), close + 1)
            bases = [match.group(2)] if match.lastindex and match.group(2) else []
            info = ClassInfo(
                name=name,
                qualified_name=name,
                file=source_file.path,
                language=source_file.language,
                bases=bases,
                decorators=decorators,
                line_start=start_line,
                line_end=end_line,
            )
            regions.append(ClassRegion(info, match.start(), close + 1))
        regions.sort(key=lambda region: (region.start_char, -region.end_char))
        # Drop regions wholly covered by another region with the same name
        # (duplicate regex hits are rare but harmless to remove).
        deduped: list[ClassRegion] = []
        seen: set[tuple[str, int]] = set()
        for region in regions:
            key = (region.info.name, region.info.line_start)
            if key not in seen:
                seen.add(key)
                deduped.append(region)
        return deduped

    def _classes_js_ts(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[ClassRegion]:
        return self._classes_brace(masked, source_file, r"\bclass\b")

    def _classes_c(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[ClassRegion]:
        pattern = re.compile(r"\b(?:class|struct)\s+([A-Za-z_]\w*)")
        regions: list[ClassRegion] = []
        for match in pattern.finditer(masked.masked):
            brace = masked.masked.find("{", match.end())
            if brace < 0:
                continue
            # Only brace-delimited struct/class bodies.
            between = masked.masked[match.end() : brace]
            if ";" in between:
                continue
            close = masked.close_for(brace)
            if close < 0:
                continue
            start_line, end_line = self._line_span(masked, match.start(), close + 1)
            info = ClassInfo(
                name=match.group(1),
                qualified_name=match.group(1),
                file=source_file.path,
                language=source_file.language,
                line_start=start_line,
                line_end=end_line,
            )
            regions.append(ClassRegion(info, match.start(), close + 1))
        return regions

    def _classes_python(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[ClassRegion]:
        lines = self._lines(masked.text)
        pattern = re.compile(r"^(?P<indent>\s*)class\s+(?P<name>[A-Za-z_]\w*)\s*(?:\((?P<bases>[^)]*)\))?\s*:")
        regions: list[ClassRegion] = []
        offsets = masked.offsets
        for index, raw in enumerate(lines):
            match = pattern.match(raw)
            if not match:
                continue
            indent = len(match.group("indent"))
            end_index = _python_block_end(lines, index, indent)
            end_char = offsets[end_index] + len(lines[end_index])
            start_char = offsets[index]
            bases = [item.strip() for item in (match.group("bases") or "").split(",") if item.strip()]
            decorators = _decorators_before(lines, index, ("@",))
            info = ClassInfo(
                name=match.group("name"),
                qualified_name=match.group("name"),
                file=source_file.path,
                language=source_file.language,
                bases=bases,
                decorators=decorators,
                line_start=index + 1,
                line_end=end_index + 1,
            )
            regions.append(ClassRegion(info, start_char, end_char))
        return regions

    def _classes_ruby(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[ClassRegion]:
        lines = self._lines(masked.text)
        pattern = re.compile(r"^\s*(class|module)\s+([A-Z]\w*(?:::[A-Z]\w*)*)")
        regions: list[ClassRegion] = []
        offsets = masked.offsets
        for index, raw in enumerate(lines):
            match = pattern.match(raw)
            if not match:
                continue
            # Approximate the end by indentation/next class keyword.
            start_char = offsets[index]
            end_index = index
            for j in range(index + 1, len(lines)):
                if re.match(r"^\s*(class|module)\b", lines[j]):
                    break
                end_index = j
            end_char = offsets[end_index] + len(lines[end_index])
            qualified = match.group(2).split("::")[-1]
            info = ClassInfo(
                name=qualified,
                qualified_name=qualified,
                file=source_file.path,
                language=source_file.language,
                line_start=index + 1,
                line_end=end_index + 1,
            )
            regions.append(ClassRegion(info, start_char, end_char))
        return regions

    def _classes_java(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[ClassRegion]:
        lines = self._lines(masked.text)
        pattern = re.compile(
            r"\b(?P<kind>class|interface|enum|record)\s+(?P<name>[A-Za-z_$][\w$]*)"
        )
        regions: list[ClassRegion] = []
        for match in pattern.finditer(masked.masked):
            name = match.group("name")
            if name in CONTROL_WORDS:
                continue
            brace = masked.masked.find("{", match.end())
            if brace < 0:
                continue
            between = masked.masked[match.end() : brace]
            if ";" in between:
                continue
            close = masked.close_for(brace)
            if close < 0:
                continue
            line_index = masked.line_of(match.start()) - 1
            decorators = _decorators_before(lines, line_index, ("@",))
            header = masked.text[match.start() : brace]
            extends = re.search(r"\bextends\s+([A-Za-z_$.][\w$.,\s]*?)(?:\bimplements\b|$)", header)
            bases = [part.strip() for part in (extends.group(1) if extends else "").split(",") if part.strip()]
            start_line, end_line = self._line_span(masked, match.start(), close + 1)
            info = ClassInfo(
                name=name,
                qualified_name=name,
                file=source_file.path,
                language=source_file.language,
                bases=bases,
                decorators=decorators,
                line_start=start_line,
                line_end=end_line,
            )
            regions.append(ClassRegion(info, match.start(), close + 1))
        return regions

    # ------------------------------------------------------- JS/TS functions
    def _functions_js_ts(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        classes: list[ClassRegion],
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        spans: list[FunctionSpan] = []
        used_header_opens: set[int] = set()
        class_by_start = {region.start_char: region for region in classes}

        # Function declarations.
        decl_re = re.compile(
            r"(?m)^[ \t]*(?P<export>export\s+(?:default\s+)?)?(?P<async>async\s+)?function\s*\*?\s*(?P<name>[A-Za-z_$][\w$]*)\s*\("
        )
        for match in decl_re.finditer(masked.text):
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            body = self._find_header_body(masked, close_paren + 1)
            if not body:
                continue
            open_brace, close_brace = body
            header_text = masked.text[match.start() : open_brace]
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            name = match.group("name")
            decorators = _decorators_before(lines, start_line - 1, ("@",))
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=name,
                kind="function",
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("js", masked.text[open_paren + 1 : close_paren]),
                decorators=decorators,
                is_exported=bool(match.group("export")),
                is_async=bool(match.group("async")) or "async function" in header_text,
                body=masked.text[match.start() : close_brace + 1],
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
            used_header_opens.add(open_paren)

        # Class methods and fields.
        class_method_re = re.compile(
            r"(?m)^[ \t]*(?:(?:public|private|protected|static|readonly|abstract|override)\s+)*"
            r"(?P<async>async\s+)?(?:(?P<accessor>get|set)\s+)?\*?(?P<name>[A-Za-z_$][\w$]*)\s*\("
        )
        for region in classes:
            region_lines = masked.text[region.start_char : region.end_char]
            for match in class_method_re.finditer(region_lines):
                absolute = region.start_char + match.start()
                name = match.group("name")
                if name in CONTROL_WORDS:
                    continue
                # Must lie inside the class body and not inside a method body.
                if not (region.start_char < absolute < region.end_char):
                    continue
                if any(
                    existing.start_char <= absolute < existing.end_char
                    for existing in spans
                ):
                    continue
                open_paren = region.start_char + match.end() - 1
                close_paren = masked.close_for(open_paren)
                if close_paren < 0:
                    continue
                body = self._find_header_body(masked, close_paren + 1)
                if not body:
                    continue
                open_brace, close_brace = body
                if close_brace > region.end_char:
                    continue
                start_line, end_line = self._line_span(masked, absolute, close_brace + 1)
                decorators = _decorators_before(lines, start_line - 1, ("@",))
                kind = "getter" if match.group("accessor") == "get" else "setter" if match.group("accessor") == "setter" else "method"
                fn = self._new_function(
                    source_file,
                    name=name,
                    qualified_name=f"{region.info.qualified_name}.{name}",
                    kind=kind,
                    line_start=start_line,
                    line_end=end_line,
                    params=_clean_params("js", masked.text[open_paren + 1 : close_paren]),
                    decorators=decorators,
                    is_exported=False,
                    is_async=bool(match.group("async")),
                    body=masked.text[absolute : close_brace + 1],
                    enclosing_class=region.info.qualified_name,
                )
                spans.append(FunctionSpan(fn, absolute, close_brace + 1, open_paren))
                used_header_opens.add(open_paren)

        # Function expressions assigned to variables.
        fn_expr_re = re.compile(
            r"(?m)^[ \t]*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*"
            r"(?::[^=\n]+)?=\s*(?P<async>async\s+)?function\s*[\w$]*\s*\("
        )
        for match in fn_expr_re.finditer(masked.text):
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            body = self._find_header_body(masked, close_paren + 1)
            if not body:
                continue
            open_brace, close_brace = body
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            name = match.group("name")
            decorators = _decorators_before(lines, start_line - 1, ("@",))
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=name,
                kind="function",
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("js", masked.text[open_paren + 1 : close_paren]),
                decorators=decorators,
                is_exported=bool(match.group("export")),
                is_async=bool(match.group("async")),
                body=masked.text[match.start() : close_brace + 1],
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
            used_header_opens.add(open_paren)

        # Arrow functions assigned to variables (parenthesised parameters).
        arrow_paren_re = re.compile(
            r"(?m)^[ \t]*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*"
            r"(?::[^=\n]+)?=\s*(?P<async>async\s+)?\("
        )
        for match in arrow_paren_re.finditer(masked.text):
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            arrow_pos = masked.masked.find("=>", close_paren + 1)
            if arrow_pos < 0:
                continue
            # Allow TS return type between ) and =>.
            if ";" in masked.masked[close_paren:arrow_pos] or "\n\n" in masked.masked[close_paren:arrow_pos]:
                continue
            end_char = self._arrow_end(masked, arrow_pos + 2)
            if end_char <= arrow_pos:
                continue
            start_line, end_line = self._line_span(masked, match.start(), end_char)
            name = match.group("name")
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=name,
                kind="arrow_func",
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("js", masked.text[open_paren + 1 : close_paren]),
                decorators=[],
                is_exported=bool(match.group("export")),
                is_async=bool(match.group("async")),
                body=masked.text[match.start() : end_char],
            )
            spans.append(FunctionSpan(fn, match.start(), end_char, open_paren))
            used_header_opens.add(open_paren)

        # Arrow functions with a single bare parameter: x => ...
        arrow_single_re = re.compile(
            r"(?m)^[ \t]*(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*"
            r"(?::[^=\n]+)?=\s*(?P<async>async\s+)?(?P<param>[A-Za-z_$][\w$]*)\s*=>"
        )
        for match in arrow_single_re.finditer(masked.text):
            arrow_pos = match.end() - 1
            end_char = self._arrow_end(masked, arrow_pos + 2)
            if end_char <= arrow_pos:
                continue
            start_line, end_line = self._line_span(masked, match.start(), end_char)
            name = match.group("name")
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=name,
                kind="arrow_func",
                line_start=start_line,
                line_end=end_line,
                params=[match.group("param")],
                decorators=[],
                is_exported=bool(match.group("export")),
                is_async=bool(match.group("async")),
                body=masked.text[match.start() : end_char],
            )
            spans.append(FunctionSpan(fn, match.start(), end_char))
            used_header_opens.add(match.start() + match.group(0).rfind("(") if "(" in match.group(0) else -1)

        # Class field arrows: `handler = async (req, res) => { ... }`.
        field_arrow_re = re.compile(
            r"(?m)^[ \t]*(?:(?:public|private|protected|static|readonly|override)\s+)*"
            r"(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?P<async>async\s+)?\("
        )
        for region in classes:
            region_text = masked.text[region.start_char : region.end_char]
            for match in field_arrow_re.finditer(region_text):
                absolute = region.start_char + match.start()
                if any(
                    existing.start_char <= absolute < existing.end_char
                    for existing in spans
                ):
                    continue
                open_paren = region.start_char + match.end() - 1
                close_paren = masked.close_for(open_paren)
                if close_paren < 0:
                    continue
                arrow_pos = masked.masked.find("=>", close_paren + 1)
                if arrow_pos < 0:
                    continue
                end_char = self._arrow_end(masked, arrow_pos + 2)
                if end_char <= arrow_pos:
                    continue
                start_line, end_line = self._line_span(masked, absolute, end_char)
                name = match.group("name")
                fn = self._new_function(
                    source_file,
                    name=name,
                    qualified_name=f"{region.info.qualified_name}.{name}",
                    kind="arrow_func",
                    line_start=start_line,
                    line_end=end_line,
                    params=_clean_params("js", masked.text[open_paren + 1 : close_paren]),
                    decorators=_decorators_before(lines, start_line - 1, ("@",)),
                    is_exported=False,
                    is_async=bool(match.group("async")),
                    body=masked.text[absolute:end_char],
                    enclosing_class=region.info.qualified_name,
                )
                spans.append(FunctionSpan(fn, absolute, end_char, open_paren))

        # Remove exact duplicates from overlapping patterns.
        spans.sort(key=lambda item: (item.start_char, -item.end_char))
        deduped: list[FunctionSpan] = []
        seen: set[tuple[int, int, str]] = set()
        for span in spans:
            key = (span.start_char, span.end_char, span.definition.name)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(span)
        # Class methods extracted twice?  Keep only non-overlapping functions,
        # preferring the larger entry point for one-line arrow callbacks.
        return deduped

    def _arrow_end(self, masked: MaskedSource, body_start: int) -> int:
        # Skip whitespace/newlines.
        text = masked.masked
        i = body_start
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return -1
        if text[i] == "{":
            close = masked.close_for(i)
            return close + 1 if close >= 0 else len(text)
        # Expression body: find a semicolon at top-level, else end of line.
        depth = 0
        j = i
        while j < len(text):
            ch = text[j]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth < 0:
                    return j
            elif ch == ";" and depth == 0:
                return j + 1
            elif ch == "\n" and depth == 0:
                return j
            j += 1
        return len(text)

    # -------------------------------------------------------- Python functions
    def _functions_python(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        classes: list[ClassRegion],
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        offsets = masked.offsets
        spans: list[FunctionSpan] = []
        def_re = re.compile(
            r"^(?P<indent>\s*)(?P<async>async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\("
        )
        for index, raw in enumerate(lines):
            match = def_re.match(raw)
            if not match:
                continue
            open_paren = offsets[index] + match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            colon = masked.masked.find(":", close_paren + 1)
            if colon < 0:
                continue
            indent = len(match.group("indent"))
            end_index = _python_block_end(lines, index, indent)
            start_char = offsets[index]
            end_char = offsets[end_index] + len(lines[end_index])
            start_line = index + 1
            end_line = end_index + 1
            name = match.group("name")
            decorators = _decorators_before(lines, index, ("@",))
            enclosing = None
            kind = "function"
            # Innermost class containing this def.
            for region in sorted(classes, key=lambda item: item.end_char - item.start_char):
                if region.start_char <= start_char < region.end_char:
                    enclosing = region.info.qualified_name
                    if indent > 0:
                        kind = "method"
                    break
            qualified = f"{enclosing}.{name}" if enclosing else name
            body = masked.text[start_char:end_char]
            is_exported = enclosing is None and not name.startswith("_")
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=qualified,
                kind=kind,
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("py", masked.text[open_paren + 1 : close_paren]),
                decorators=decorators,
                is_exported=is_exported,
                is_async=bool(match.group("async")),
                body=body,
                enclosing_class=enclosing,
            )
            spans.append(FunctionSpan(fn, start_char, end_char, open_paren))
        return spans

    def _python_main_span(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> FunctionSpan | None:
        lines = self._lines(masked.text)
        pattern = re.compile(
            r"^(?P<indent>\s*)if\s+__name__\s*==\s*['\"]__main__['\"]\s*:"
        )
        for index, raw in enumerate(lines):
            match = pattern.match(raw)
            if not match or len(match.group("indent")) != 0:
                continue
            end_index = _python_block_end(lines, index, 0)
            start_char = masked.offsets[index]
            end_char = masked.offsets[end_index] + len(lines[end_index])
            start_line = index + 1
            end_line = end_index + 1
            fn = self._synthetic_function(
                source_file, "__main__", start_line, end_line, start_char, end_char, "function"
            )
            fn.body_text = masked.text[start_char:end_char]
            return FunctionSpan(fn, start_char, end_char, synthetic=True)
        return None

    # ----------------------------------------------------------- PHP functions
    def _functions_php(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        classes: list[ClassRegion],
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        pattern = re.compile(
            r"(?m)^[ \t]*(?:(?P<mods>(?:public|protected|private|static|final|abstract)\s+)*)"
            r"function\s+&?\s*(?P<name>[A-Za-z_]\w*)\s*\("
        )
        spans: list[FunctionSpan] = []
        for match in pattern.finditer(masked.text):
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            body = self._find_header_body(masked, close_paren + 1)
            if not body:
                continue
            open_brace, close_brace = body
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            name = match.group("name")
            enclosing = None
            kind = "function"
            for region in sorted(classes, key=lambda item: item.end_char - item.start_char):
                if region.start_char <= match.start() < region.end_char:
                    enclosing = region.info.qualified_name
                    kind = "method"
                    break
            decorators = _decorators_before(lines, start_line - 1, ("#[", "@", "["))
            qualified = f"{enclosing}.{name}" if enclosing else name
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=qualified,
                kind=kind,
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("php", masked.text[open_paren + 1 : close_paren]),
                decorators=decorators,
                is_exported=enclosing is None,
                is_async=False,
                body=masked.text[match.start() : close_brace + 1],
                enclosing_class=enclosing,
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
        return spans

    # ---------------------------------------------------------- Java functions
    def _functions_java(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        classes: list[ClassRegion],
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        method_re = re.compile(
            r"(?m)^[ \t]*(?P<prefix>(?:(?:" + "|".join(JAVA_MODIFIERS) + r")\s+)*"
            r"(?:<[^>\n]+>\s*)?)(?P<type>[A-Za-z_$][\w$<>\[\], .?]*?)\s+"
            r"(?P<name>[A-Za-z_$][\w$]*)\s*\("
        )
        spans: list[FunctionSpan] = []
        for match in method_re.finditer(masked.text):
            name = match.group("name")
            first_token = match.group("prefix").strip().split()[0] if match.group("prefix").strip() else ""
            if first_token in {"return", "new", "throw", "else", "case", "assert", "if", "for", "while", "switch", "catch"}:
                continue
            if name in CONTROL_WORDS:
                continue
            # Only methods inside a class/interface.
            containing = [
                region for region in classes if region.start_char <= match.start() < region.end_char
            ]
            if not containing:
                continue
            region = min(containing, key=lambda item: item.end_char - item.start_char)
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            body = self._find_header_body(masked, close_paren + 1)
            if not body:
                continue
            open_brace, close_brace = body
            if close_brace > region.end_char:
                continue
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            decorators = _decorators_before(lines, start_line - 1, ("@",))
            prefix_text = match.group("prefix")
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=f"{region.info.qualified_name}.{name}",
                kind="method",
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("java", masked.text[open_paren + 1 : close_paren]),
                decorators=decorators,
                is_exported="public" in prefix_text.split(),
                is_async=False,
                body=masked.text[match.start() : close_brace + 1],
                enclosing_class=region.info.qualified_name,
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
        return spans

    # ------------------------------------------------------------ Go functions
    def _functions_go(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        pattern = re.compile(
            r"(?m)^[ \t]*func\s*(?:\((?P<recv>[^)]*)\)\s*)?(?P<name>[A-Za-z_]\w*)\s*\("
        )
        spans: list[FunctionSpan] = []
        for match in pattern.finditer(masked.text):
            name = match.group("name")
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            # Go places the opening brace on the same line as the signature.
            line_end = masked.text.find("\n", close_paren)
            line_end = len(masked.text) if line_end < 0 else line_end
            brace = masked.masked.find("{", close_paren + 1, line_end)
            if brace < 0:
                continue
            close_brace = masked.close_for(brace)
            if close_brace < 0:
                continue
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            recv = (match.group("recv") or "").strip()
            enclosing = None
            kind = "function"
            if recv:
                type_match = IDENTIFIER_RE.findall(recv)
                if type_match:
                    enclosing = type_match[-1]
                    kind = "method"
            qualified = f"{enclosing}.{name}" if enclosing else name
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=qualified,
                kind=kind,
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("go", masked.text[open_paren + 1 : close_paren]),
                decorators=[],
                is_exported=bool(name and name[0].isupper()),
                is_async=False,
                body=masked.text[match.start() : close_brace + 1],
                enclosing_class=enclosing,
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
        return spans

    # ---------------------------------------------------------- Ruby functions
    def _functions_ruby(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        classes: list[ClassRegion],
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        pattern = re.compile(
            r"^(?P<indent>\s*)def\s+(?:self\.)?(?P<name>[A-Za-z_]\w*[!?=]?)\s*(?:\((?P<params>[^)]*)\))?"
        )
        spans: list[FunctionSpan] = []
        offsets = masked.offsets
        for index, raw in enumerate(lines):
            match = pattern.match(raw)
            if not match:
                continue
            # Track Ruby block nesting to an approximate `end`.
            depth = 1
            end_index = len(lines) - 1
            for j in range(index + 1, len(lines)):
                stripped = lines[j].strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if re.match(r"^(class|module|def|if|unless|case|begin|while|until|for|do)\b", stripped):
                    depth += 1
                elif re.match(r"^end\b", stripped):
                    depth -= 1
                    if depth == 0:
                        end_index = j
                        break
                end_index = j
            start_char = offsets[index]
            end_char = offsets[end_index] + len(lines[end_index])
            enclosing = None
            kind = "function"
            for region in classes:
                if region.start_char <= start_char < region.end_char:
                    enclosing = region.info.qualified_name
                    kind = "method"
            name = match.group("name")
            qualified = f"{enclosing}.{name}" if enclosing else name
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=qualified,
                kind=kind,
                line_start=index + 1,
                line_end=end_index + 1,
                params=_clean_params("ruby", match.group("params") or ""),
                decorators=[],
                is_exported=enclosing is None and not name.startswith("_"),
                is_async=False,
                body=masked.text[start_char:end_char],
                enclosing_class=enclosing,
            )
            spans.append(FunctionSpan(fn, start_char, end_char, start_char + raw.find("(")))
        return spans

    # --------------------------------------------------------- C# functions
    def _functions_cs(
        self,
        masked: MaskedSource,
        source_file: SourceFile,
        classes: list[ClassRegion],
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        method_re = re.compile(
            r"(?m)^[ \t]*(?P<mods>(?:(?:public|private|protected|internal|static|virtual|override|async|sealed|abstract|extern|partial|new)\s+)*)"
            r"(?:<[^>\n]+>\s*)?(?P<type>[A-Za-z_$][\w$<>\[\],.? ]+?)\s+"
            r"(?P<name>[A-Za-z_$][\w$]*)\s*\("
        )
        spans: list[FunctionSpan] = []
        for match in method_re.finditer(masked.text):
            name = match.group("name")
            if name in CONTROL_WORDS:
                continue
            containing = [
                region for region in classes if region.start_char <= match.start() < region.end_char
            ]
            if not containing:
                continue
            region = min(containing, key=lambda item: item.end_char - item.start_char)
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            body = self._find_header_body(masked, close_paren + 1)
            if not body:
                continue
            open_brace, close_brace = body
            if close_brace > region.end_char:
                continue
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            decorators = _decorators_before(lines, start_line - 1, ("[", "@"))
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=f"{region.info.qualified_name}.{name}",
                kind="method",
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("java", masked.text[open_paren + 1 : close_paren]),
                decorators=decorators,
                is_exported="public" in match.group("mods").split(),
                is_async="async" in match.group("mods").split(),
                body=masked.text[match.start() : close_brace + 1],
                enclosing_class=region.info.qualified_name,
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
        return spans

    # ------------------------------------------------------- C/C++ functions
    def _functions_c(
        self, masked: MaskedSource, source_file: SourceFile
    ) -> list[FunctionSpan]:
        lines = self._lines(masked.text)
        pattern = re.compile(
            r"(?m)^[ \t]*(?P<prefix>(?:(?:static|inline|extern|const|virtual|explicit|friend|unsigned|signed|long|short)\s+)*)"
            r"(?P<type>[A-Za-z_][\w:<>,\s*&]*?)\s+(?P<name>[A-Za-z_~][\w:]*)\s*\("
        )
        spans: list[FunctionSpan] = []
        for match in pattern.finditer(masked.text):
            name = match.group("name").split("::")[-1]
            if name in CONTROL_WORDS:
                continue
            # Only top-level functions/definitions with a brace body; this
            # excludes calls (which have no return type before them).
            if any(
                ch in masked.masked[match.start() : match.end()]
                for ch in ("=", "return", "new ")
            ):
                continue
            open_paren = match.end() - 1
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            line_end = masked.text.find("\n", close_paren)
            line_end = len(masked.text) if line_end < 0 else line_end
            brace = masked.masked.find("{", close_paren + 1, max(line_end + 200, close_paren + 1))
            if brace < 0:
                continue
            between = masked.masked[close_paren + 1 : brace]
            if ";" in between:
                continue
            close_brace = masked.close_for(brace)
            if close_brace < 0:
                continue
            start_line, end_line = self._line_span(masked, match.start(), close_brace + 1)
            fn = self._new_function(
                source_file,
                name=name,
                qualified_name=name,
                kind="function",
                line_start=start_line,
                line_end=end_line,
                params=_clean_params("cpp", masked.text[open_paren + 1 : close_paren]),
                decorators=[],
                is_exported=False,
                is_async=False,
                body=masked.text[match.start() : close_brace + 1],
            )
            spans.append(FunctionSpan(fn, match.start(), close_brace + 1, open_paren))
        return spans

    # ------------------------------------------------------------- imports
    def _extract_imports(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        language = masked.language
        if language in {"js", "ts"}:
            self._imports_js_ts(analysis, masked)
        elif language == "py":
            self._imports_python(analysis, masked)
        elif language == "php":
            self._imports_php(analysis, masked)
        elif language == "java":
            self._imports_java(analysis, masked)
        elif language == "go":
            self._imports_go(analysis, masked)
        elif language == "rb":
            self._imports_ruby(analysis, masked)
        elif language == "cs":
            self._imports_cs(analysis, masked)

    def _add_import(
        self,
        analysis: FileAnalysis,
        *,
        module: str,
        local_name: str,
        imported: str | None,
        kind: str,
        line: int,
        is_relative: bool = False,
        level: int = 0,
    ) -> None:
        if not module and kind not in {"side_effect"}:
            return
        analysis.imports.append(
            ImportBinding(
                source_file=analysis.file.path,
                module=module,
                local_name=local_name,
                imported=imported,
                kind=kind,
                line=line,
                is_relative=is_relative or module.startswith("."),
                level=level,
            )
        )

    def _imports_js_ts(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        text = masked.text
        module_re = re.compile(
            r"(?m)^[ \t]*import\s+(?P<clause>[^;\n]+?)\s+from\s+['\"](?P<module>[^'\"]+)['\"]"
        )
        for match in module_re.finditer(text):
            clause = match.group("clause").strip()
            module = match.group("module")
            line = masked.line_of(match.start())
            clause = re.sub(r"^type\s+", "", clause)
            clause = clause.replace("type ", " ")
            # default and namespace imports
            namespace = re.search(r"\*\s+as\s+([A-Za-z_$][\w$]*)", clause)
            if namespace:
                self._add_import(
                    analysis,
                    module=module,
                    local_name=namespace.group(1),
                    imported=None,
                    kind="namespace",
                    line=line,
                )
            brace = re.search(r"\{(?P<body>.*)\}", clause)
            if brace:
                for item in brace.group("body").split(","):
                    item = item.strip()
                    if not item:
                        continue
                    parts = re.split(r"\s+as\s+", item, maxsplit=1)
                    imported = parts[0].strip()
                    local = parts[1].strip() if len(parts) > 1 else imported
                    if imported and local:
                        self._add_import(
                            analysis,
                            module=module,
                            local_name=local,
                            imported=imported,
                            kind="named",
                            line=line,
                        )
            default = re.split(r"[,{]", clause, maxsplit=1)[0].strip()
            if default and not default.startswith("*") and re.fullmatch(r"[A-Za-z_$][\w$]*", default):
                self._add_import(
                    analysis,
                    module=module,
                    local_name=default,
                    imported="default",
                    kind="default",
                    line=line,
                )
        side_effect_re = re.compile(r"(?m)^[ \t]*import\s+['\"](?P<module>[^'\"]+)['\"]")
        for match in side_effect_re.finditer(text):
            self._add_import(
                analysis,
                module=match.group("module"),
                local_name="",
                imported=None,
                kind="side_effect",
                line=masked.line_of(match.start()),
            )

        require_re = re.compile(
            r"(?m)^[ \t]*(?P<decl>const|let|var)\s+(?P<lhs>[^=\n]+?)\s*=\s*require\s*\(\s*['\"](?P<module>[^'\"]+)['\"]\s*\)"
        )
        for match in require_re.finditer(text):
            lhs = match.group("lhs").strip()
            module = match.group("module")
            line = masked.line_of(match.start())
            self._require_lhs(analysis, lhs, module, line)

    def _require_lhs(
        self, analysis: FileAnalysis, lhs: str, module: str, line: int
    ) -> None:
        lhs = lhs.strip()
        if lhs.startswith("{"):
            body = lhs.strip("{}")
            for item in body.split(","):
                item = item.strip()
                if not item:
                    continue
                if ":" in item:
                    imported, local = [part.strip() for part in item.split(":", 1)]
                else:
                    imported = local = item.strip()
                imported = imported.split("=")[0].strip()
                local = local.split("=")[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", imported) and re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                    self._add_import(
                        analysis,
                        module=module,
                        local_name=local,
                        imported=imported,
                        kind="named",
                        line=line,
                    )
            return
        if re.fullmatch(r"[A-Za-z_$][\w$]*", lhs):
            self._add_import(
                analysis,
                module=module,
                local_name=lhs,
                imported=None,
                kind="namespace",
                line=line,
            )

    def _imports_python(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        text = masked.text
        from_re = re.compile(
            r"(?m)^[ \t]*from[ \t]+(?P<dots>\.*)(?P<module>[A-Za-z_][\w.]*)?[ \t]+import[ \t]+(?P<names>[^\n#]+)"
        )
        for match in from_re.finditer(text):
            dots = match.group("dots") or ""
            module = match.group("module") or ""
            if not dots and not module:
                continue
            level = len(dots)
            names = match.group("names").strip()
            if names.startswith("("):
                # Join continuation lines until the closing parenthesis.
                rest = text[match.end() :]
                close = rest.find(")")
                names = names[1:] + (" " + rest[:close] if close >= 0 else "")
                names = names.replace("\\", " ").replace("\n", " ").replace(")", "")
            names = names.split("#", 1)[0]
            names = names.replace("\\\n", " ").replace("\n", " ")
            for item in names.split(","):
                item = item.strip()
                if not item:
                    continue
                parts = re.split(r"\s+as\s+", item, maxsplit=1)
                imported = parts[0].strip()
                local = parts[1].strip() if len(parts) > 1 else imported
                if imported == "*":
                    self._add_import(
                        analysis,
                        module=(dots + module),
                        local_name="*",
                        imported="*",
                        kind="wildcard",
                        line=masked.line_of(match.start()),
                        is_relative=bool(dots),
                        level=level,
                    )
                    continue
                if not re.fullmatch(r"[A-Za-z_]\w*", imported) or not local:
                    continue
                self._add_import(
                    analysis,
                    module=(dots + module),
                    local_name=local,
                    imported=imported,
                    kind="named",
                    line=masked.line_of(match.start()),
                    is_relative=bool(dots),
                    level=level,
                )
        import_re = re.compile(r"(?m)^[ \t]*import[ \t]+(?P<names>[^#\n]+)")
        for match in import_re.finditer(text):
            for item in match.group("names").split(","):
                item = item.strip().split(" as ")
                module = item[0].strip()
                local = item[1].strip() if len(item) > 1 else module.split(".")[0]
                if not re.fullmatch(r"[A-Za-z_][\w.]*", module):
                    continue
                self._add_import(
                    analysis,
                    module=module,
                    local_name=local,
                    imported=None,
                    kind="namespace",
                    line=masked.line_of(match.start()),
                )

    def _imports_php(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        text = masked.text
        first_class = re.search(r"\b(?:class|interface|trait)\s+[A-Za-z_]\w*", text)
        limit = first_class.start() if first_class else len(text)
        use_re = re.compile(r"(?m)^[ \t]*use[ \t]+(?:function[ \t]+|const[ \t]+)?(?P<body>[^;]+);")
        for match in use_re.finditer(text[:limit]):
            body = match.group("body").strip()
            prefix = ""
            if "\\{" in body:
                prefix = body.split("\\{", 1)[0].strip("\\").strip() + "\\"
                group = body.split("\\{", 1)[1].split("}", 1)[0]
                items = [item.strip() for item in group.split(",")]
            else:
                items = [body]
            for item in items:
                parts = re.split(r"\s+as\s+", item, maxsplit=1)
                qualified = (prefix + parts[0].strip().lstrip("\\")).strip()
                if not qualified:
                    continue
                local = parts[1].strip() if len(parts) > 1 else qualified.split("\\")[-1]
                self._add_import(
                    analysis,
                    module=qualified.rsplit("\\", 1)[0] if "\\" in qualified else qualified,
                    local_name=local,
                    imported=qualified.split("\\")[-1],
                    kind="class",
                    line=masked.line_of(match.start()),
                )
        # require/include file references are useful clues, not symbol tables.
        for match in re.finditer(
            r"(?:require|include)(?:_once)?\s*\(?\s*['\"](?P<path>[^'\"]+)['\"]",
            text,
        ):
            self._add_import(
                analysis,
                module=match.group("path"),
                local_name="",
                imported=None,
                kind="file",
                line=masked.line_of(match.start()),
                is_relative=match.group("path").startswith("."),
            )

    def _imports_java(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        for match in re.finditer(
            r"(?m)^[ \t]*import[ \t]+(?P<static>static[ \t]+)?(?P<name>[A-Za-z_$][\w$.]*)(?P<wildcard>\.[ \t]*\*)?[ \t]*;",
            masked.text,
        ):
            full = match.group("name")
            line = masked.line_of(match.start())
            if match.group("wildcard"):
                self._add_import(
                    analysis,
                    module=full,
                    local_name="",
                    imported="*",
                    kind="wildcard",
                    line=line,
                )
                continue
            if match.group("static"):
                module, _sep, member = full.rpartition(".")
                self._add_import(
                    analysis,
                    module=module,
                    local_name=member,
                    imported=member,
                    kind="static",
                    line=line,
                )
                continue
            local = full.split(".")[-1]
            self._add_import(
                analysis,
                module=full,
                local_name=local,
                imported=local,
                kind="class",
                line=line,
            )

    def _imports_go(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        text = masked.text
        spec_re = re.compile(
            r"(?m)^[ \t]*(?:(?P<alias>[A-Za-z_.]\w*)[ \t]+)?(?P<path>\"[^\"]+\")[ \t]*$"
        )
        blocks = list(re.finditer(r"import[ \t]*\((?P<body>.*?)\)", text, re.S))
        for block in blocks:
            for spec in spec_re.finditer(block.group("body")):
                self._add_go_import(analysis, spec, block.start(), masked)
        for match in re.finditer(
            r"(?m)^[ \t]*import[ \t]+(?:(?P<alias>[A-Za-z_.]\w*)[ \t]+)?(?P<path>\"[^\"]+\")",
            text,
        ):
            self._add_go_import(analysis, match, 0, masked)

    def _add_go_import(
        self,
        analysis: FileAnalysis,
        match: re.Match[str],
        base: int,
        masked: MaskedSource,
    ) -> None:
        path = match.group("path").strip('"')
        alias = match.groupdict().get("alias") if "alias" in match.groupdict() else None
        local = alias or path.rstrip("/").split("/")[-1]
        if local in {"_", "."}:
            return
        self._add_import(
            analysis,
            module=path,
            local_name=local,
            imported=path.rstrip("/").split("/")[-1],
            kind="package",
            line=masked.line_of(base + match.start()),
        )

    def _imports_ruby(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        for match in re.finditer(
            r"(?m)^[ \t]*require(?:_relative)?[ \t]+['\"](?P<path>[^'\"]+)['\"]",
            masked.text,
        ):
            path = match.group("path")
            self._add_import(
                analysis,
                module=path,
                local_name=path.split("/")[-1],
                imported=None,
                kind="file",
                line=masked.line_of(match.start()),
                is_relative=bool(re.match(r"require_relative", match.group(0))),
            )

    def _imports_cs(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        for match in re.finditer(
            r"(?m)^[ \t]*using[ \t]+(?:(?P<alias>[A-Za-z_]\w*)\s*=\s*)?(?P<name>[A-Za-z_][\w.]*)[ \t]*;",
            masked.text,
        ):
            name = match.group("name")
            if name in {"var", "static"}:
                continue
            self._add_import(
                analysis,
                module=name.rpartition(".")[0] if "." in name else name,
                local_name=match.group("alias") or name.split(".")[-1],
                imported=name.split(".")[-1],
                kind="namespace",
                line=masked.line_of(match.start()),
            )

    # --------------------------------------------------------------- calls
    def _extract_calls(
        self,
        analysis: FileAnalysis,
        masked: MaskedSource,
        spans: list[FunctionSpan],
    ) -> None:
        text = masked.text
        language = masked.language
        spans_sorted = sorted(spans, key=lambda item: (item.start_char, -item.end_char))
        header_opens = {span.header_open for span in spans if span.header_open >= 0}

        if language == "php":
            callee_pattern = r"\\?[A-Za-z_]\w*(?:\s*(?:->|::|\\|\.)\s*\$?[A-Za-z_]\w*)*"
        elif language in {"js", "ts"}:
            callee_pattern = r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*"
        else:
            callee_pattern = r"[A-Za-z_$][\w$]*(?:\s*(?:->|::|\.)\s*[A-Za-z_$][\w$]*)*"
        call_re = re.compile(
            r"(?<![A-Za-z0-9_$])(" + callee_pattern + r")\s*\("
        )
        seen: set[tuple[int, int, str]] = set()
        for match in call_re.finditer(masked.masked):
            callee_raw = match.group(1).strip()
            open_paren = match.end() - 1
            if open_paren in header_opens:
                continue
            close_paren = masked.close_for(open_paren)
            if close_paren < 0:
                continue
            callee_expression = re.sub(r"\s+", "", callee_raw)
            simple = self._simple_callee(callee_expression, language)
            if not simple:
                continue
            # Bare control/keyword calls are declarations or language
            # keywords.  Keyword-like final methods in a chain are recovered
            # by the chained-member pass below (e.g. response.getWriter().print).
            if simple in CONTROL_WORDS:
                continue
            # Declaration headers are skipped through their recorded opening
            # parenthesis.  Calls after return/new/throw are real calls and
            # must not be filtered here.
            preceding = masked.text[max(0, match.start() - 12) : match.start()]
            is_new = bool(re.search(r"\bnew\s+$", preceding))
            args = self._args(text, masked, open_paren, close_paren)
            if simple == "require" and args and re.search(r"['\"][^'\"]+['\"]", args[0]):
                continue
            owner = self._call_owner(match.start(), spans_sorted)
            if owner is None:
                # Python top-level calls outside the guarded __main__ block
                # are module import-time code; do not invent an entry.
                continue
            caller_id = owner.definition.id
            expression = callee_expression
            receiver, dispatch = self._split_receiver(expression, language)
            dynamic = self._is_dynamic(expression, receiver, simple, language)
            dynamic = dynamic or (
                language in {"js", "ts"} and is_new and simple == "Function"
            )
            call = CallSite(
                id=make_call_id(analysis.file.path, masked.line_of(match.start()), match.start(), expression),
                caller=caller_id,
                callee_name=expression,
                callee_resolved=None,
                file=analysis.file.path,
                line=masked.line_of(match.start()),
                args_summary=short(", ".join(args), 160),
                is_dynamic=dynamic,
                resolution_note="dynamic call" if dynamic else "",
                args=args,
                receiver=receiver,
                callee_simple=simple,
                expression=expression,
                is_new=is_new,
                dispatch=dispatch,
                col=match.start(),
            )
            key = (call.line, call.col, call.callee_name)
            if key in seen:
                continue
            seen.add(key)
            analysis.calls.append(call)

        # Chained member calls.  The plain callee regex only sees the final
        # identifier (for Java's response.getWriter().print() it may even
        # suppress a keyword-like "print"); recover the full receiver chain
        # so sink rules can see response.getWriter().print as one call.
        base = r"[A-Za-z_$][\w$]*"
        member = r"(?:\s*(?:->|::|\.)\s*[A-Za-z_$][\w$]*)"
        call = r"\s*\([^()\n]*\)"
        chain_patterns = [
            base + member + "+" + call + member + "+",
            base + call + member + "+",
        ]
        for pattern in chain_patterns:
            # Do not start in the middle of an existing member chain: for
            # response.getWriter().print the short suffix getWriter().print
            # is redundant because the previous alternative already captured
            # the full chain.
            chain_re = re.compile(
                r"(?<![A-Za-z0-9_$.:>])(" + pattern + r")\s*\("
            )
            for match in chain_re.finditer(masked.masked):
                open_paren = match.end() - 1
                if open_paren in header_opens:
                    continue
                close_paren = masked.close_for(open_paren)
                if close_paren < 0:
                    continue
                owner = self._call_owner(match.start(), spans_sorted)
                if owner is None:
                    continue
                callee_expression = re.sub(r"\s+", "", match.group(1))
                simple = self._simple_callee(callee_expression, language)
                if not simple:
                    continue
                args = self._args(text, masked, open_paren, close_paren)
                receiver, dispatch = self._split_receiver(callee_expression, language)
                dynamic = self._is_dynamic(callee_expression, receiver, simple, language)
                call = CallSite(
                    id=make_call_id(
                        analysis.file.path,
                        masked.line_of(match.start()),
                        open_paren,
                        callee_expression,
                    ),
                    caller=owner.definition.id,
                    callee_name=callee_expression,
                    callee_resolved=None,
                    file=analysis.file.path,
                    line=masked.line_of(match.start()),
                    args_summary=short(", ".join(args), 160),
                    is_dynamic=dynamic,
                    resolution_note="dynamic call" if dynamic else "",
                    args=args,
                    receiver=receiver,
                    callee_simple=simple,
                    expression=callee_expression,
                    is_new=False,
                    dispatch=dispatch,
                    col=open_paren,
                )
                key = (call.line, call.col, call.callee_name)
                if key in seen:
                    continue
                seen.add(key)
                analysis.calls.append(call)

        # Dynamic bracket invocation: window[name](...), obj[handler](...).
        if language in {"js", "ts"}:
            bracket_re = re.compile(
                r"(?<![A-Za-z0-9_$])((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\[([^\]\n]+)\]\s*\("
            )
            for match in bracket_re.finditer(masked.masked):
                open_paren = match.end() - 1
                close_paren = masked.close_for(open_paren)
                if close_paren < 0:
                    continue
                owner = self._call_owner(match.start(), spans_sorted)
                if owner is None:
                    continue
                args = self._args(text, masked, open_paren, close_paren)
                expression = re.sub(r"\s+", "", match.group(0)[: match.group(0).rfind("(")])
                call = CallSite(
                    id=make_call_id(analysis.file.path, masked.line_of(match.start()), match.start(), expression),
                    caller=owner.definition.id,
                    callee_name=expression,
                    callee_resolved=None,
                    file=analysis.file.path,
                    line=masked.line_of(match.start()),
                    args_summary=short(", ".join(args), 160),
                    is_dynamic=True,
                    resolution_note="computed/member call target",
                    args=args,
                    receiver=match.group(1),
                    callee_simple="<dynamic>",
                    expression=expression,
                    dispatch="computed",
                    col=match.start(),
                )
                key = (call.line, call.col, call.callee_name)
                if key not in seen:
                    seen.add(key)
                    analysis.calls.append(call)

    def _simple_callee(self, expression: str, language: str) -> str:
        if language == "php":
            for operator in ("->", "::", "\\", "."):
                if operator in expression:
                    expression = expression.rsplit(operator, 1)[-1]
            return expression.lstrip("$")
        expression = re.split(r"\.|->|::", expression)[-1]
        return expression.lstrip("$")

    def _split_receiver(self, expression: str, language: str) -> tuple[str, str]:
        if re.search(r"->", expression):
            receiver, _sep, _method = expression.rpartition("->")
            return receiver, "member:" + receiver
        if "::" in expression:
            receiver, _sep, _method = expression.rpartition("::")
            return receiver, "static"
        if "." in expression:
            receiver, _sep, _method = expression.rpartition(".")
            if receiver in {"this", "$this"}:
                return receiver, "this"
            if receiver in {"self", "cls"}:
                return receiver, "self"
            if receiver == "super":
                return receiver, "super"
            return receiver, "member"
        return "", "plain"

    def _is_dynamic(
        self, expression: str, receiver: str, simple: str, language: str
    ) -> bool:
        if language in {"js", "ts"}:
            return simple in JS_DYNAMIC or (simple == "eval") or (
                simple == "require" and False
            )
        if language == "py":
            return simple in PY_DYNAMIC or expression in {"importlib.import_module"}
        if language == "php":
            return simple in PHP_DYNAMIC
        if language == "java":
            return any(expression.endswith(suffix) for suffix in JAVA_DYNAMIC_SUFFIXES) or simple == "invoke"
        if language == "rb":
            return simple in RB_DYNAMIC
        if language == "cs":
            return simple in CS_DYNAMIC
        return False

    def _args(
        self,
        text: str,
        masked: MaskedSource,
        open_paren: int,
        close_paren: int,
    ) -> list[str]:
        raw = text[open_paren + 1 : close_paren]
        masked_args = masked.masked[open_paren + 1 : close_paren]
        return _split_top_level(raw, masked_args)

    def _call_owner(self, position: int, spans: list[FunctionSpan]) -> FunctionSpan | None:
        candidates = [
            span for span in spans if span.start_char <= position < span.end_char
        ]
        if not candidates:
            return None
        # Innermost span; non-synthetic wins ties.
        candidates.sort(key=lambda span: (span.end_char - span.start_char, span.synthetic))
        return candidates[0]

    # --------------------------------------------------------- assignments
    def _extract_assignments(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        language = masked.language
        owners = analysis.line_owner_map(masked.text.count("\n") + 1)
        lines = self._lines(masked.text)
        for line_number, original in enumerate(lines, start=1):
            owner = owners.get(line_number)
            if not owner:
                continue
            for match in self._assignment_matches(original, language):
                lhs, rhs = self._clean_assignment(match, language)
                if not lhs or not rhs:
                    continue
                if lhs in CONTROL_WORDS:
                    continue
                function = analysis.function_by_id().get(owner)
                if function and line_number == function.line_start and language in {"java", "cs", "go"}:
                    # Method declarations contain no assignments; skip guards
                    # used by annotations/default arguments.
                    if "=" in original and "(" in original and ")" in original and ";" not in original:
                        pass
                analysis.assignments.append(
                    Assignment(
                        function_id=owner,
                        lhs=lhs,
                        rhs=rhs,
                        line=line_number,
                        text=original,
                        statement=original.strip(),
                        lhs_names=lhs_root_names(lhs),
                    )
                )

    def _assignment_matches(self, line: str, language: str) -> list[tuple[str, str]]:
        # Remove line comment fragments for assignment parsing.
        code = line
        if language in {"js", "ts", "java", "go", "cs", "c", "cpp"}:
            code = re.sub(r"//.*$", "", code)
        if language in {"py", "rb"}:
            code = re.sub(r"#.*$", "", code)
        stripped = code.strip()
        if not stripped:
            return []
        results: list[tuple[str, str]] = []
        if language in {"js", "ts"}:
            decl = re.match(
                r"^(?P<export>export\s+)?(?P<kind>const|let|var)\s+(?P<lhs>[^=;]+?)\s*=(?P<rhs>[^;]+)(?:;.*)?$",
                stripped,
            )
            if decl:
                lhs = self._strip_js_type(decl.group("lhs").strip())
                results.append((lhs, decl.group("rhs").strip()))
            elif re.match(
                r"^(?P<lhs>(?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*(?:\.\s*[A-Za-z_$][\w$]*|\[[^\]]+\]))*)\s*=(?![=>])(?P<rhs>.+?)(?:;.*)?$",
                stripped,
            ):
                match = re.match(
                    r"^(?P<lhs>(?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*(?:\.\s*[A-Za-z_$][\w$]*|\[[^\]]+\]))*)\s*=(?![=>])(?P<rhs>.+?)(?:;.*)?$",
                    stripped,
                )
                if match:
                    results.append((match.group("lhs").strip(), match.group("rhs").strip()))
            return results
        if language == "py":
            if re.match(r"^(if|elif|while|for|with|assert|return|raise|yield|toml|await|async)\b", stripped):
                return []
            match = re.match(r"^(?P<lhs>[^=]+?)\s*(?P<op>=)\s*(?P<rhs>.+)$", stripped)
            if not match:
                return []
            lhs = match.group("lhs").strip()
            if "==" in stripped and "=" in stripped and stripped.index("=") == stripped.find("=="):
                return []
            if "(" in lhs and not lhs.startswith("("):
                return []
            lhs = re.sub(r"\s*:\s*[^=]+$", "", lhs).strip()
            results.append((lhs, match.group("rhs").strip()))
            return results
        # C-like / Ruby / Go / PHP assignments.
        if stripped.startswith(("if ", "if(", "elif", "while", "for ", "switch", "catch", "return ", "else", "case ", "assert ", "raise ", "throw ")):
            return []
        if language == "php":
            match = re.match(
                r"^(?P<lhs>\$?[A-Za-z_]\w*(?:\s*(?:->|::|\[[^\]]+\])\s*\$?[A-Za-z_]\w*)*)\s*(?P<op>\.?=|\+=|-=|\*=|/=)\s*(?P<rhs>.+?)(?:;.*)?$",
                stripped,
            )
        elif language == "go":
            match = re.match(
                r"^(?:(?P<lhs>[^:=\n]+?)\s*(?P<op>:=|=)\s*(?P<rhs>.+?))(?:;.*)?$",
                stripped,
            )
            if match and "," in match.group("lhs"):
                # Split multi-target short declarations into one record each.
                rhs = match.group("rhs").strip()
                for target in match.group("lhs").split(","):
                    target = target.strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", target):
                        results.append((target, rhs))
                return results
        else:
            match = re.match(
                r"^(?:(?:var|final|val|const|static|readonly)\s+)?(?:[A-Za-z_$][\w$<>,.\[\]? ]*\s+)?"
                r"(?P<lhs>\$?[A-Za-z_$][\w$]*(?:\s*(?:\.|->|::)\s*\$?[A-Za-z_$][\w$]*|\[[^\]]+\])*)\s*"
                r"(?P<op>=(?![=>])|\+=|-=|\*=|/=)\s*(?P<rhs>.+?)(?:;.*)?$",
                stripped,
            )
        if match:
            lhs = match.group("lhs").strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", lhs) or "." in lhs or "->" in lhs or "::" in lhs or lhs.startswith("$"):
                results.append((lhs, match.group("rhs").strip()))
        return results

    def _strip_js_type(self, lhs: str) -> str:
        lhs = lhs.strip()
        if lhs.startswith("{"):
            return lhs
        if ":" in lhs:
            lhs = lhs.split(":", 1)[0].strip()
        return lhs

    def _clean_assignment(self, match: tuple[str, str], language: str) -> tuple[str, str]:
        lhs, rhs = match
        lhs = lhs.strip()
        rhs = rhs.strip()
        if language == "py":
            rhs = rhs.rstrip()
        if rhs.endswith(";"):
            rhs = rhs.rstrip(";").rstrip()
        lhs = lhs.strip("*& ")
        if not lhs or not rhs or lhs in {"=", "=="}:
            return "", ""
        return lhs[:240], rhs[:2000]

    # ------------------------------------------------------------ branches
    def _extract_branches(self, analysis: FileAnalysis, masked: MaskedSource) -> None:
        language = masked.language
        owners = analysis.line_owner_map(masked.text.count("\n") + 1)
        if language == "py":
            self._branches_python(analysis, masked, owners)
        elif language == "rb":
            return
        else:
            self._branches_brace(analysis, masked, owners, language)

    def _add_branch(
        self,
        analysis: FileAnalysis,
        lines: list[str],
        owners: dict[int, str],
        *,
        function_id: str | None,
        kind: str,
        start_line: int,
        end_line: int,
        condition: str,
        is_exception: bool = False,
    ) -> None:
        if not function_id:
            return
        text = lines[start_line - 1].strip() if 0 < start_line <= len(lines) else condition
        analysis.branches.append(
            Branch(
                function_id=function_id,
                kind=kind,
                condition=condition.strip() or text,
                line_start=start_line,
                line_end=max(start_line, end_line),
                text=text[:240],
                is_exception=is_exception,
            )
        )

    def _branches_brace(
        self,
        analysis: FileAnalysis,
        masked: MaskedSource,
        owners: dict[int, str],
        language: str,
    ) -> None:
        text = masked.text
        masked_text = masked.masked
        lines = self._lines(text)
        python_style = language in {"go"}
        if language in {"js", "ts", "java", "php", "cs", "c", "cpp"}:
            keyword_re = re.compile(r"\b(if|switch|catch|try)\b")
        else:
            keyword_re = re.compile(r"\b(if|switch|select|try)\b")
        for match in keyword_re.finditer(masked_text):
            keyword = match.group(1)
            start_pos = match.start()
            line = masked.line_of(start_pos)
            owner = owners.get(line)
            if keyword == "try":
                brace = masked_text.find("{", match.end())
                if brace < 0 or ";" in masked_text[match.end() : brace]:
                    continue
                close = masked.close_for(brace)
                if close < 0:
                    continue
                end_line = masked.line_of(close)
                self._add_branch(
                    analysis,
                    lines,
                    owners,
                    function_id=owner,
                    kind="try",
                    start_line=line,
                    end_line=end_line,
                    condition="try",
                    is_exception=True,
                )
                continue
            if keyword == "catch":
                open_paren = masked_text.find("(", match.end())
                condition = "catch"
                search_from = match.end()
                if open_paren >= 0 and "{" not in masked_text[match.end() : open_paren]:
                    close_paren = masked.close_for(open_paren)
                    if close_paren < 0:
                        continue
                    condition = "catch (" + text[open_paren + 1 : close_paren].strip() + ")"
                    search_from = close_paren + 1
                brace = masked_text.find("{", search_from)
                if brace < 0:
                    continue
                close = masked.close_for(brace)
                if close < 0:
                    continue
                self._add_branch(
                    analysis,
                    lines,
                    owners,
                    function_id=owner,
                    kind="catch",
                    start_line=line,
                    end_line=masked.line_of(close),
                    condition=condition,
                    is_exception=True,
                )
                continue
            # if / switch
            search_from = match.end()
            condition = keyword
            brace = -1
            close_paren = -1
            if keyword == "switch" or (language != "go" and masked_text[search_from : search_from + 1] == " "):
                pass
            if language == "go":
                brace = masked_text.find("{", match.end())
                if brace < 0:
                    continue
                condition = keyword + " " + text[match.end() : brace].strip()
            else:
                open_paren = masked_text.find("(", match.end())
                newline_before = text.find("\n", match.end())
                if open_paren >= 0 and (newline_before < 0 or open_paren < newline_before):
                    close_paren = masked.close_for(open_paren)
                    if close_paren < 0:
                        continue
                    condition = text[match.start() : close_paren + 1].strip()
                    search_from = close_paren + 1
                else:
                    condition = text[match.start() : match.end()].strip()
                brace = masked_text.find("{", search_from)
                newline = masked_text.find("\n", search_from)
                # Support Allman-style braces for C-family code.
                if brace >= 0 and newline >= 0 and newline < brace:
                    between = masked_text[search_from:newline]
                    if between.strip():
                        # No brace: single-statement if/switch.
                        end_line = line
                        self._add_branch(
                            analysis,
                            lines,
                            owners,
                            function_id=owner,
                            kind=keyword,
                            start_line=line,
                            end_line=end_line,
                            condition=condition,
                        )
                        continue
                    brace = masked_text.find("{", newline)
            if brace < 0:
                continue
            if ";" in masked_text[search_from:brace]:
                # Likely crossed into a later declaration.
                continue
            close = masked.close_for(brace)
            if close < 0:
                continue
            self._add_branch(
                analysis,
                lines,
                owners,
                function_id=owner,
                kind=keyword,
                start_line=line,
                end_line=masked.line_of(close),
                condition=re.sub(r"\s+", " ", condition).strip().rstrip("{").strip(),
            )

    def _branches_python(
        self, analysis: FileAnalysis, masked: MaskedSource, owners: dict[int, str]
    ) -> None:
        lines = self._lines(masked.text)
        pattern = re.compile(r"^(?P<indent>\s*)(?P<kind>if|elif|try|except|with|for|while)\b(?P<rest>.*)$")
        for index, raw in enumerate(lines):
            match = pattern.match(raw)
            if not match:
                continue
            keyword = match.group("kind")
            # Only control-flow branches are included; loops/with are not
            # reachable-condition "branches" in this simplified model.
            if keyword not in {"if", "elif", "except"} and keyword != "try":
                continue
            indent = len(match.group("indent"))
            end_index = _python_block_end(lines, index, indent)
            condition = raw.strip()
            if keyword == "if":
                condition = "if " + raw.strip()[2:].strip().rstrip(":")
            elif keyword == "elif":
                condition = "elif " + raw.strip()[4:].strip().rstrip(":")
            elif keyword == "except":
                condition = condition.rstrip(":")
            condition = condition.rstrip(":")
            self._add_branch(
                analysis,
                lines,
                owners,
                function_id=owners.get(index + 1),
                kind=keyword,
                start_line=index + 1,
                end_line=end_index + 1,
                condition=condition,
                is_exception=keyword in {"try", "except"},
            )
