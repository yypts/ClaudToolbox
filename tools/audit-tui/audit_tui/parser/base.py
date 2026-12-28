"""Parser abstractions and language-neutral structural records.

No target code is ever imported, executed or handed to a language runtime.  A
parser receives source text and returns plain dataclasses.
"""
from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any

from ..core.model import CallSite, FunctionDef, SourceFile

PARSER_SCHEMA_VERSION = 4


def short(text: str, limit: int = 240) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def line_count(text: str) -> int:
    if not text:
        return 0
    return text.count("\n") + (0 if text.endswith("\n") else 1)


IDENTIFIER_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def identifiers(text: str) -> list[str]:
    """Return identifiers in first-appearance order."""

    seen: set[str] = set()
    result: list[str] = []
    for match in IDENTIFIER_RE.finditer(text or ""):
        value = match.group(0)
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def lhs_root_names(lhs: str) -> list[str]:
    """Best-effort target names for an assignment.

    The parser passes the target/name expression (not the declaration type).
    For a destructuring or tuple target every identifier is considered; for
    ``order.template`` both roots are kept.  It is deliberately over-tainting
    and syntactic only, never pointer or alias analysis.
    """

    lhs = (lhs or "").strip()
    if not lhs:
        return []
    ignored = {
        "const",
        "let",
        "var",
        "final",
        "val",
        "readonly",
        "public",
        "private",
        "protected",
        "static",
    }
    return [name for name in identifiers(lhs) if name not in ignored]


@dataclass
class ImportBinding:
    source_file: str
    module: str
    local_name: str
    imported: str | None
    kind: str
    line: int
    is_relative: bool = False
    level: int = 0
    resolved_file: str | None = None
    resolved_symbol: str | None = None
    resolved_dir: str = ""
    is_external: bool = False
    alias_of: str = ""

    @property
    def display(self) -> str:
        if self.imported:
            return f"{self.local_name} <- {self.module}:{self.imported}"
        return f"{self.local_name} <- {self.module}"


@dataclass
class Assignment:
    function_id: str
    lhs: str
    rhs: str
    line: int
    text: str = ""
    statement: str = ""
    lhs_names: list[str] = field(default_factory=list)


@dataclass
class Branch:
    function_id: str
    kind: str
    condition: str
    line_start: int
    line_end: int
    text: str
    is_exception: bool = False


@dataclass
class ClassInfo:
    name: str
    qualified_name: str
    file: str
    language: str
    bases: list[str] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    line_start: int = 0
    line_end: int = 0


@dataclass
class FileAnalysis:
    file: SourceFile
    functions: list[FunctionDef] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)
    imports: list[ImportBinding] = field(default_factory=list)
    assignments: list[Assignment] = field(default_factory=list)
    branches: list[Branch] = field(default_factory=list)
    classes: list[ClassInfo] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    # -- derived lookups -----------------------------------------------------
    def function_by_id(self) -> dict[str, FunctionDef]:
        return {function.id: function for function in self.functions}

    def line_owner_map(self, max_line: int | None = None) -> dict[int, str]:
        """Map each line to the innermost function containing it.

        Synthetic module functions cover whole files, so this method is what
        keeps lines inside real methods attributed to the method rather than
        also to the file-level script entry.
        """

        limit = max_line or self.file.lines or 0
        owners: dict[int, str] = {}
        spans = sorted(
            (
                (max(1, fn.line_start), max(1, fn.line_end), fn.is_synthetic, fn.id)
                for fn in self.functions
                if not fn.is_stub
            ),
            key=lambda item: (item[1] - item[0], item[2]),
        )
        # First writer wins: spans are sorted shortest first, so every line is
        # attributed to the innermost containing function.  Synthetic module
        # spans only fill lines no real function covers.
        for start, end, _synthetic, function_id in spans:
            for line in range(start, min(end, limit) + 1):
                if line not in owners:
                    owners[line] = function_id
        return owners

    def calls_by_function(self) -> dict[str, list[CallSite]]:
        grouped: dict[str, list[CallSite]] = {}
        for call in self.calls:
            grouped.setdefault(call.caller, []).append(call)
        for values in grouped.values():
            values.sort(key=lambda call: (call.line, call.col, call.id))
        return grouped


def analysis_payload(analysis: FileAnalysis) -> dict[str, Any]:
    """Serialise to a JSON-safe cache payload."""

    return {
        "schema": PARSER_SCHEMA_VERSION,
        "file": asdict(analysis.file),
        "functions": [asdict(item) for item in analysis.functions],
        "calls": [asdict(item) for item in analysis.calls],
        "imports": [asdict(item) for item in analysis.imports],
        "assignments": [asdict(item) for item in analysis.assignments],
        "branches": [asdict(item) for item in analysis.branches],
        "classes": [asdict(item) for item in analysis.classes],
        "parse_errors": list(analysis.parse_errors),
    }


def _filter_known(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    fields = getattr(cls, "__dataclass_fields__", {})
    return {key: value for key, value in data.items() if key in fields}


def analysis_from_payload(payload: dict[str, Any]) -> FileAnalysis:
    """Restore a cache payload, ignoring unknown future fields."""

    return FileAnalysis(
        file=SourceFile(**_filter_known(SourceFile, payload.get("file", {}))),
        functions=[
            FunctionDef(**_filter_known(FunctionDef, item))
            for item in payload.get("functions", [])
        ],
        calls=[CallSite(**_filter_known(CallSite, item)) for item in payload.get("calls", [])],
        imports=[
            ImportBinding(**_filter_known(ImportBinding, item))
            for item in payload.get("imports", [])
        ],
        assignments=[
            Assignment(**_filter_known(Assignment, item))
            for item in payload.get("assignments", [])
        ],
        branches=[
            Branch(**_filter_known(Branch, item)) for item in payload.get("branches", [])
        ],
        classes=[
            ClassInfo(**_filter_known(ClassInfo, item)) for item in payload.get("classes", [])
        ],
        parse_errors=list(payload.get("parse_errors", [])),
    )


class BaseParser(ABC):
    """A string-only parser interface."""

    mode = "fallback"

    def __init__(self, languages: set[str] | None = None) -> None:
        self.languages = languages or set()

    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    def supports(self, language: str) -> bool:
        return not self.languages or language in self.languages

    def analyze(self, source_file: SourceFile, text: str) -> FileAnalysis:
        analysis = self._analyze(source_file, text)
        self._finalize(analysis)
        source_file.parse_mode = self.mode
        source_file.parse_errors = list(analysis.parse_errors)
        return analysis

    @abstractmethod
    def _analyze(self, source_file: SourceFile, text: str) -> FileAnalysis:
        raise NotImplementedError

    def _finalize(self, analysis: FileAnalysis) -> None:
        # Guarantee unique, readable function IDs even for overloads and
        # duplicate arrow assignments.
        seen: dict[str, int] = {}
        remap: dict[str, str] = {}
        for function in analysis.functions:
            base = function.id
            count = seen.get(base, 0)
            if count:
                function.id = f"{base}#L{function.line_start}"
            seen[base] = count + 1
            remap[base] = function.id
            function.body_text = function.body_text[:12000]
            function.params = [param.strip() for param in function.params if param.strip()]
        if remap:
            for call in analysis.calls:
                if call.caller in remap:
                    call.caller = remap[call.caller]
            for assignment in analysis.assignments:
                assignment.function_id = remap.get(assignment.function_id, assignment.function_id)
            for branch in analysis.branches:
                branch.function_id = remap.get(branch.function_id, branch.function_id)

        # Guarantee unique call IDs.
        seen_calls: dict[str, int] = {}
        for call in analysis.calls:
            base = call.id
            count = seen_calls.get(base, 0)
            if count:
                call.id = f"{base}#{count}"
            seen_calls[base] = count + 1


def make_function_id(file_path: str, qualified_name: str) -> str:
    return f"{file_path}::{qualified_name}"


def make_call_id(file_path: str, line: int, col: int, name: str) -> str:
    clean = re.sub(r"\s+", "", name or "call")[:80]
    return f"{file_path}:{line}:{col}:{clean}"
