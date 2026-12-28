"""Shared data model for algotrace-tui.

Every analysis artefact is a plain dataclass so it can be serialised into the
on-disk cache, inspected by the UI, and copied into a user's own notes.  The
schema follows the public specification; a few UI-only helper objects live
next to the public records without changing their fields.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class BinaryInfo:
    path: str
    sha256: str
    file_type: str  # elf / pe / macho / raw
    arch: str  # x86 / x86_64 / arm / aarch64 / mips / riscv / unknown
    bits: int
    endianness: str
    entry_point: int | None
    sections: list[dict]
    protections: list[str]


@dataclass
class InputPoint:
    id: str
    kind: str  # read / scanf / gets / fgets / getline / argv / syscall_read / stdin_loop
    function: str
    address: int
    call_expr: str
    target_buffer: str
    buffer_size: int | None
    confidence: str


@dataclass
class ComparePoint:
    id: str
    kind: str  # memcmp / strcmp / strncmp / byte_loop_cmp / direct_cmp
    function: str
    address: int
    call_expr: str
    operand1: str
    operand2: str
    target_literal: str | None
    confidence: str
    notes: str = ""


@dataclass
class ConstantTable:
    id: str
    kind: str  # sbox / inv_sbox / permutation / xor_key / round_const / magic / base64_table / crc_table / unknown
    function: str
    address: int
    size: int
    endianness: str
    values: bytes
    hex_preview: str
    matched_algorithm: str | None
    diff_from_standard: str | None
    confidence: str


@dataclass
class TransformStep:
    id: str
    chain_id: str
    order: int
    address: int
    kind: str  # xor / add / sub / mul / shift / rotate / sbox / permute / swap / feistel_round / arx / encode / hash / unknown
    operation: str
    operand_summary: str
    operand_address: int | None
    loop_info: dict | None
    confidence: str
    notes: str = ""


@dataclass
class TransformChain:
    id: str
    name: str
    input_point: str
    compare_point: str
    steps: list[TransformStep]
    constant_tables: list[str]
    detected_algorithm: str | None
    algorithm_variant: str | None
    is_invertible: str  # yes / no / partial / unknown
    confidence: str
    limitations: list[str]
    notes: str = ""


@dataclass
class CodeSkeleton:
    id: str
    chain_id: str
    direction: str  # forward / inverse / solve
    language: str = "python"
    code: str = ""
    placeholders: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    confidence: str = "low"


@dataclass
class AlgorithmMatch:
    """A fingerprint hit.  Kept separate from chains because a binary may
    contain helper routines (e.g. an unused AES S-box) that are not on the
    traced input -> compare path."""

    name: str
    variant: str | None
    confidence: str
    function: str
    address: int
    is_invertible: str
    evidence: list[str] = field(default_factory=list)
    constant_tables: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class LogEntry:
    level: str  # info / warn / error / success
    message: str
    address: int | None = None


@dataclass
class AnalysisResult:
    """UI-facing aggregate produced by the analysis pipeline."""

    binary: BinaryInfo | None = None
    input_points: list[InputPoint] = field(default_factory=list)
    compare_points: list[ComparePoint] = field(default_factory=list)
    constant_tables: list[ConstantTable] = field(default_factory=list)
    chains: list[TransformChain] = field(default_factory=list)
    skeletons: list[CodeSkeleton] = field(default_factory=list)
    algorithms: list[AlgorithmMatch] = field(default_factory=list)
    logs: list[LogEntry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    cache_hit: bool = False
    cache_key: str = ""
    elapsed_ms: float = 0.0
    rules_fingerprint: str = ""
    disassembly: Any = None  # UI-only DisassemblyView, never cached

    def chain_by_id(self, chain_id: str | None) -> TransformChain | None:
        for chain in self.chains:
            if chain.id == chain_id:
                return chain
        return None

    def input_by_id(self, input_id: str | None) -> InputPoint | None:
        for point in self.input_points:
            if point.id == input_id:
                return point
        return None

    def compare_by_id(self, compare_id: str | None) -> ComparePoint | None:
        for point in self.compare_points:
            if point.id == compare_id:
                return point
        return None

    def table_by_id(self, table_id: str | None) -> ConstantTable | None:
        for table in self.constant_tables:
            if table.id == table_id:
                return table
        return None

    def skeleton(self, chain_id: str, direction: str) -> CodeSkeleton | None:
        for skeleton in self.skeletons:
            if skeleton.chain_id == chain_id and skeleton.direction == direction:
                return skeleton
        return None

    def algorithm_by_chain(self, chain: TransformChain | None) -> AlgorithmMatch | None:
        if chain is None or not chain.detected_algorithm:
            return None
        name = chain.detected_algorithm.upper()
        for match in self.algorithms:
            base = match.name.upper()
            if base == name or name.startswith(base) or base.startswith(name):
                return match
        return None


# ---------------------------------------------------------------------------
# Serialisation helpers (cache + --json)

def _clean(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"__bytes__": value.hex()}
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return value


def _restore(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {"__bytes__"}:
            return bytes.fromhex(value["__bytes__"])
        return {k: _restore(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_restore(v) for v in value]
    return value


def model_to_dict(model: Any) -> dict[str, Any]:
    return {k: _clean(v) for k, v in asdict(model).items()}


def model_from_dict(cls: type, data: dict[str, Any]) -> Any:
    fields = cls.__dataclass_fields__
    kwargs = {}
    for name, spec in fields.items():
        if name not in data:
            continue
        value = _restore(data[name])
        if name == "steps" and cls is TransformChain:
            value = [model_from_dict(TransformStep, item) for item in value]
        elif name == "sections" and cls is BinaryInfo:
            value = [dict(item) for item in value]
        kwargs[name] = value
    return cls(**kwargs)


def result_to_dict(result: AnalysisResult) -> dict[str, Any]:
    return {
        "binary": model_to_dict(result.binary) if result.binary else None,
        "input_points": [model_to_dict(x) for x in result.input_points],
        "compare_points": [model_to_dict(x) for x in result.compare_points],
        "constant_tables": [model_to_dict(x) for x in result.constant_tables],
        "chains": [model_to_dict(x) for x in result.chains],
        "skeletons": [model_to_dict(x) for x in result.skeletons],
        "algorithms": [model_to_dict(x) for x in result.algorithms],
        "logs": [model_to_dict(x) for x in result.logs],
        "warnings": list(result.warnings),
        "cache_hit": result.cache_hit,
        "cache_key": result.cache_key,
        "elapsed_ms": result.elapsed_ms,
        "rules_fingerprint": result.rules_fingerprint,
    }


def result_from_dict(data: dict[str, Any]) -> AnalysisResult:
    result = AnalysisResult()
    if data.get("binary"):
        result.binary = model_from_dict(BinaryInfo, data["binary"])
    result.input_points = [model_from_dict(InputPoint, x) for x in data.get("input_points", [])]
    result.compare_points = [model_from_dict(ComparePoint, x) for x in data.get("compare_points", [])]
    result.constant_tables = [model_from_dict(ConstantTable, x) for x in data.get("constant_tables", [])]
    result.chains = [model_from_dict(TransformChain, x) for x in data.get("chains", [])]
    result.skeletons = [model_from_dict(CodeSkeleton, x) for x in data.get("skeletons", [])]
    result.algorithms = [model_from_dict(AlgorithmMatch, x) for x in data.get("algorithms", [])]
    result.logs = [model_from_dict(LogEntry, x) for x in data.get("logs", [])]
    result.warnings = list(data.get("warnings", []))
    result.cache_hit = bool(data.get("cache_hit", False))
    result.cache_key = str(data.get("cache_key", ""))
    result.elapsed_ms = float(data.get("elapsed_ms", 0.0))
    result.rules_fingerprint = str(data.get("rules_fingerprint", ""))
    return result
