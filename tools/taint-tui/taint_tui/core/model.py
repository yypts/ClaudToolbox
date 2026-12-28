"""Core data model for taint-tui.

The public dataclasses in this module intentionally mirror the specification.
A few optional fields are appended with defaults so cached results can be
deserialised without breaking older reports.
"""
from __future__ import annotations

import dataclasses
import types
import typing
from dataclasses import dataclass, field
from typing import Any, Union, get_args, get_origin, get_type_hints

ANALYZER_VERSION = "1.0.0"


@dataclass
class BinaryInfo:
    path: str
    sha256: str
    file_type: str
    arch: str
    bits: int
    endianness: str
    is_pie: bool | None
    entry_point: int | None
    sections: list[dict]
    protections: list[str]
    size: int = 0
    image_base: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass
class TaintSource:
    id: str
    kind: str
    function: str
    address: int
    call_expr: str
    target_buffer: str
    buffer_size: int | None
    confidence: str
    notes: str = ""


@dataclass
class PropagationStep:
    address: int
    mnemonic: str
    op_str: str
    effect: str
    location: str
    offset_delta: int | None
    confidence: str


@dataclass
class TaintSink:
    id: str
    kind: str
    function: str
    address: int
    instruction: str
    detail: str
    tainted_operand: str
    offset_from_source: int | None
    confidence: str


@dataclass
class TaintPath:
    id: str
    source: str
    sink: str
    steps: list[PropagationStep]
    function_chain: list[str]
    branch_summary: list[str]
    offset: int | None
    confidence: str
    limitations: list[str]
    explanation: str
    snippet: str
    source_module: str = "static"


@dataclass
class FunctionInfo:
    id: str
    name: str
    address: int
    size: int
    is_exported: bool
    instructions: int
    calls: list[str]
    called_by: list[str]
    has_source: bool
    has_sink: bool
    notes: str = ""
    confidence: str = "high"


@dataclass
class AnalysisResult:
    binary: BinaryInfo
    functions: list[FunctionInfo]
    sources: list[TaintSource]
    sinks: list[TaintSink]
    paths: list[TaintPath]
    warnings: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    analyzer_version: str = ANALYZER_VERSION
    generated_at: str = ""

    def function_by_id(self, function_id: str) -> FunctionInfo | None:
        for func in self.functions:
            if func.id == function_id:
                return func
        return None

    def source_by_id(self, source_id: str) -> TaintSource | None:
        for source in self.sources:
            if source.id == source_id:
                return source
        return None

    def sink_by_id(self, sink_id: str) -> TaintSink | None:
        for sink in self.sinks:
            if sink.id == sink_id:
                return sink
        return None

    def path_by_id(self, path_id: str) -> TaintPath | None:
        for path in self.paths:
            if path.id == path_id:
                return path
        return None


# ---------------------------------------------------------------------------
# Small typed JSON helpers (cache files are plain JSON, no pickle)


def dataclass_to_dict(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: dataclass_to_dict(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, (list, tuple)):
        return [dataclass_to_dict(v) for v in value]
    if isinstance(value, dict):
        return {str(k): dataclass_to_dict(v) for k, v in value.items()}
    return value


def _rebuild(annotation: Any, value: Any, globalns: dict[str, Any]) -> Any:
    if value is None:
        return None
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin in (Union, types.UnionType):
        candidates = [a for a in args if a is not type(None)]
        if not candidates:
            return value
        if len(candidates) == 1:
            return _rebuild(candidates[0], value, globalns)
        for candidate in candidates:
            try:
                return _rebuild(candidate, value, globalns)
            except (TypeError, ValueError, KeyError):
                continue
        return value
    if origin in (list, tuple):
        inner = args[0] if args else Any
        return [_rebuild(inner, item, globalns) for item in value]
    if origin is dict:
        kt = args[0] if args else Any
        vt = args[1] if len(args) > 1 else Any
        return {_rebuild(kt, k, globalns): _rebuild(vt, v, globalns) for k, v in value.items()}
    if isinstance(annotation, type) and dataclasses.is_dataclass(annotation):
        hints = get_type_hints(annotation, globalns)
        kwargs = {}
        for f in dataclasses.fields(annotation):
            if f.name in value:
                kwargs[f.name] = _rebuild(hints.get(f.name, Any), value[f.name], globalns)
        return annotation(**kwargs)
    return value


def dataclass_from_dict(cls: type, data: dict[str, Any]) -> Any:
    import sys

    globalns = vars(typing).copy()
    module = sys.modules.get(cls.__module__)
    if module is not None:
        globalns.update(vars(module))
    hints = get_type_hints(cls, globalns)
    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name in data:
            kwargs[f.name] = _rebuild(hints.get(f.name, Any), data[f.name], globalns)
        elif f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING:
            kwargs[f.name] = _rebuild(hints.get(f.name, Any), None, globalns)
    return cls(**kwargs)


def confidence_rank(confidence: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(confidence, 1)


def lower_confidence(confidence: str, levels: int = 1) -> str:
    order = ["low", "medium", "high"]
    idx = order.index(confidence) if confidence in order else 0
    return order[max(0, idx - levels)]
