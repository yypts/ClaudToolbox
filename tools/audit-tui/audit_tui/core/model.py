"""Core, serialisable data model for audit-tui.

The first block of fields mirrors the public specification.  Fields after the
``# optional analysis metadata`` markers are additive, cache-friendly details
used by the TUI; they all have defaults so consumers can ignore them.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class SourceFile:
    path: str
    language: str
    size: int
    lines: int
    sha256: str
    parse_mode: str
    parse_errors: list[str] = field(default_factory=list)
    is_ignored: bool = False
    ignore_reason: str = ""

    @property
    def parsed(self) -> bool:
        return not self.is_ignored and self.parse_mode in {"treesitter", "fallback"}


@dataclass
class FunctionDef:
    id: str
    file: str
    language: str
    name: str
    qualified_name: str
    kind: str
    line_start: int
    line_end: int
    params: list[str]
    decorators: list[str]
    is_exported: bool
    is_async: bool
    body_text: str
    enclosing_class: str | None = None
    # -- optional analysis metadata -----------------------------------------
    class_decorators: list[str] = field(default_factory=list)
    class_bases: list[str] = field(default_factory=list)
    is_synthetic: bool = False
    is_stub: bool = False

    @property
    def label(self) -> str:
        return self.qualified_name or self.name

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line_start}"


@dataclass
class CallSite:
    id: str
    caller: str
    callee_name: str
    callee_resolved: str | None
    file: str
    line: int
    args_summary: str
    is_dynamic: bool
    resolution_note: str
    # -- optional analysis metadata -----------------------------------------
    args: list[str] = field(default_factory=list)
    receiver: str = ""
    callee_simple: str = ""
    expression: str = ""
    is_new: bool = False
    module_hint: str = ""
    # Resolver-only hint: "this", "self", "super", "import", "plain" ...
    dispatch: str = ""
    col: int = 0


@dataclass
class EntryPoint:
    id: str
    function: str
    kind: str
    framework: str
    route: str
    handler_name: str
    file: str
    line: int
    decorator_or_call: str
    confidence: str
    notes: str = ""


@dataclass
class TaintSource:
    id: str
    function: str
    kind: str
    expression: str
    file: str
    line: int
    language: str


@dataclass
class Sink:
    id: str
    name: str
    category: str
    severity: str
    function: str
    file: str
    line: int
    call_expr: str
    language: str
    notes: str = ""
    # -- optional analysis metadata -----------------------------------------
    call_id: str = ""
    argument: str = ""


@dataclass
class Sanitizer:
    id: str
    name: str
    patterns: list[str]
    neutralizes: list[str]
    language: str
    confidence: str = "medium"


@dataclass
class AuditPath:
    id: str
    entry: str
    source: str
    sink: str
    hops: list[str]
    control_flow: list[str]
    sanitizers_seen: list[str]
    confidence: str
    false_positive_risks: list[str]
    snippet: str
    explanation: str
    # -- optional analysis metadata -----------------------------------------
    control_flow_lines: list[int] = field(default_factory=list)
    control_flow_sites: list[dict[str, object]] = field(default_factory=list)
    edge_call_ids: list[str] = field(default_factory=list)


@dataclass
class ProjectGraph:
    files: dict[str, SourceFile]
    functions: dict[str, FunctionDef]
    calls: list[CallSite]
    entries: list[EntryPoint]
    sources: list[TaintSource]
    sinks: list[Sink]
    sanitizers: list[Sanitizer]
    paths: list[AuditPath]
    callgraph: dict[str, list[str]]
    reverse_callgraph: dict[str, list[str]]
    unresolved_calls: list[CallSite]
    stats: dict[str, Any]
    # -- optional project metadata ------------------------------------------
    root: str = ""
    mode: str = ""
    requested_mode: str = ""
    project_frameworks: list[str] = field(default_factory=list)
    mode_label: str = ""
    notes: list[str] = field(default_factory=list)

    def functions_in_file(self, relpath: str) -> list[FunctionDef]:
        return sorted(
            (fn for fn in self.functions.values() if fn.file == relpath),
            key=lambda fn: (fn.line_start, fn.name),
        )

    def entry_by_function(self, function_id: str) -> list[EntryPoint]:
        return [entry for entry in self.entries if entry.function == function_id]

    def path_by_id(self, path_id: str) -> AuditPath | None:
        return next((path for path in self.paths if path.id == path_id), None)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def confidence_rank(value: str) -> int:
    """Numeric rank used for sorting/filtering (higher is stronger)."""

    return {"high": 3, "medium": 2, "low": 1, "info": 0}.get(value, 0)


def severity_rank(value: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(value, 0)


def function_to_dict(function: FunctionDef) -> dict[str, Any]:
    return asdict(function)


def function_from_dict(data: dict[str, Any]) -> FunctionDef:
    known = {
        "id",
        "file",
        "language",
        "name",
        "qualified_name",
        "kind",
        "line_start",
        "line_end",
        "params",
        "decorators",
        "is_exported",
        "is_async",
        "body_text",
        "enclosing_class",
        "class_decorators",
        "class_bases",
        "is_synthetic",
        "is_stub",
    }
    return FunctionDef(**{key: value for key, value in data.items() if key in known})
