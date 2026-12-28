"""Constant table extraction and modified-variant diffing.

Evidence comes from raw section bytes plus static table references found in
disassembly.  Standard tables are matched by exact bytes; modified variants
are only reported for data that is actually referenced (or, for Base64, is a
64-character printable run), which keeps false positives low.  Diffing is a
plain byte comparison -- there is no attempt to infer a semantic change.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.binary_loader import BinaryImage
from ..core.constants import table_values
from ..core.dataflow import FunctionDataflow
from ..core.disasm_engine import Disassembly, Instruction
from ..core.model import ConstantTable
from ..core.rules import Rules

_EXCLUDED_SECTION_TOKENS = (
    "got", "plt", "dynamic", "dynstr", "dynsym", "hash", "interp", "comment",
    "eh_frame", "debug", "reloc", "stab", "symtab", "strtab", "note", "gnu.version",
)
_DATA_SECTION_NAMES = {
    ".rodata", ".data", ".data.rel.ro", ".rdata", ".rdata$r", "__const", "__cstring",
    "__data", "__data.rel.ro", ".sdata", ".data1", ".lit4", ".lit8",
}


@dataclass
class BuiltinSpec:
    id: str
    label: str
    kind: str
    values: bytes
    match_algorithm: str
    family: str
    allow_modified: bool
    confidence: str
    baseline: bool = True
    alphabet: bool = False

    @property
    def size(self) -> int:
        return len(self.values)


@dataclass
class TableRef:
    address: int
    function: str
    instruction: Instruction
    index: bool = False


@dataclass
class ConstantExtraction:
    tables: list[ConstantTable]
    builtin_specs: list[BuiltinSpec]
    family_rules: dict[str, dict[str, Any]]
    magic_found: dict[str, int]
    refs: dict[int, list[TableRef]] = field(default_factory=dict)


def _is_data_section(section) -> bool:
    if not section.data or section.executable:
        return False
    name = section.name.lower()
    if section.name in _DATA_SECTION_NAMES:
        return True
    if any(token in name for token in _EXCLUDED_SECTION_TOKENS):
        return False
    return section.readable and not name.startswith(".text")


def _build_specs(rules: Rules) -> list[BuiltinSpec]:
    specs: list[BuiltinSpec] = []
    for rule in rules.table_rules():
        try:
            values = table_values(rule)
        except Exception:
            continue
        specs.append(
            BuiltinSpec(
                id=str(rule.get("id")),
                label=str(rule.get("label", rule.get("id"))),
                kind=str(rule.get("kind", "unknown")),
                values=values,
                match_algorithm=str(rule.get("match_algorithm", rule.get("id"))),
                family=str(rule.get("family", rule.get("id"))),
                allow_modified=bool(rule.get("allow_modified", False)),
                confidence=str(rule.get("confidence", "high")),
                baseline=bool(rule.get("baseline", True)),
                alphabet=bool(rule.get("alphabet", False)),
            )
        )
    return specs


def _collect_refs(view: Disassembly, image: BinaryImage) -> dict[int, list[TableRef]]:
    refs: dict[int, list[TableRef]] = {}
    for entry in view.function_entries:
        for insn in view.instructions_in_range(entry.start, entry.end):
            for ref in insn.mem_refs:
                addr = ref.absolute
                if addr is None:
                    continue
                if not image.is_data_address(addr):
                    continue
                if not image.read_va(addr, 1):
                    continue
                refs.setdefault(addr, []).append(TableRef(addr, entry.name, insn, ref.index is not None))
    return refs


def _ref_functions(refs: dict[int, list[TableRef]], address: int, size: int) -> list[tuple[int, str]]:
    found: dict[tuple[int, str], int] = {}
    for addr, items in refs.items():
        if address <= addr < address + size or address - 512 <= addr < address:
            for item in items:
                if address <= addr < address + size:
                    key = (item.instruction.address, item.function)
                    found[key] = addr
    return sorted(found, key=lambda k: k[0])


def _function_for_table(view: Disassembly, image: BinaryImage, refs_map: dict[int, list[TableRef]], address: int, size: int) -> str:
    direct = _ref_functions(refs_map, address, size)
    # Prefer references whose instruction actually touches inside the table.
    for _insn_addr, func in direct:
        return func
    sym = image.object_symbol_near(address, window=4)
    if sym:
        return sym.name
    # Fall back to a symbol/function name for the address.
    name = image.symbol_name(address)
    if name:
        return name
    return "data"


def _fmt_value(byte: int, alphabet: bool) -> str:
    if alphabet:
        char = chr(byte)
        if char == "\0":
            return "NUL"
        if 32 <= byte < 127:
            return f"'{char}'"
        return f"0x{byte:02x}"
    return f"0x{byte:02x}"


def _diff_description(label: str, baseline: bytes, actual: bytes, max_items: int = 5) -> tuple[str, int]:
    diffs = [i for i in range(min(len(baseline), len(actual))) if baseline[i] != actual[i]]
    alphabet = len(baseline) == 64 and all(32 <= b < 127 for b in baseline)
    shown = diffs[:max_items]
    parts = [f"{label}: {len(diffs)} 处差异"]
    if shown:
        parts.append("；".join(
            f"[{i}] {_fmt_value(baseline[i], alphabet)}→{_fmt_value(actual[i], alphabet)}" for i in shown
        ))
    if len(diffs) > max_items:
        parts.append(f"… 其余 {len(diffs) - max_items} 处省略")
    return "；".join(parts), len(diffs)


def _confidence_for_diff(diff: int, rules: Rules) -> str:
    conf = rules.constants.get("modified_confidence", {})
    high = int(conf.get("high_max_diff", 5))
    medium = int(conf.get("medium_max_diff", 20))
    if diff <= high:
        return "high"
    if diff <= medium:
        return "medium"
    return "low"


def _variant_match_name(family: str) -> str:
    return {
        "base64": "base64_custom",
        "aes_sbox": "aes_sbox_modified",
        "sm4_sbox": "sm4_sbox_modified",
        "crc32": "crc32_modified",
    }.get(family, f"{family}_modified")


def _printable_runs(data: bytes, min_len: int = 57, max_len: int = 160) -> list[tuple[int, bytes]]:
    runs: list[tuple[int, bytes]] = []
    start = None
    for i, byte in enumerate(data + b"\x00"):
        printable = 33 <= byte <= 126
        if printable and start is None:
            start = i
        elif not printable and start is not None:
            length = i - start
            if min_len <= length <= max_len:
                runs.append((start, data[start:i]))
            start = None
    return runs


def extract_constant_tables(
    view: Disassembly,
    rules: Rules,
    flows: dict[int, FunctionDataflow] | None = None,
) -> ConstantExtraction:
    image = view.image
    specs = _build_specs(rules)
    family_rules = {str(f.get("family")): f for f in rules.constants.get("families", [])}
    refs_map = _collect_refs(view, image)
    max_scan = int(rules.constants.get("max_scan_bytes", 4 * 1024 * 1024))
    sections = [s for s in image.sections if _is_data_section(s)]
    dense: list[tuple[Any, bytes]] = []
    for section in sections:
        data = section.data[:max_scan]
        if data:
            dense.append((section, data))

    raw_tables: list[ConstantTable] = []
    covered: list[tuple[int, int]] = []  # (start, end) already explained

    def is_covered(address: int, size: int) -> bool:
        for start, end in covered:
            if start <= address and address + size <= end:
                return True
            if start <= address < end or start < address + size <= end:
                return True
        return False

    # 1) Exact standard signature search.
    for spec in specs:
        if not spec.baseline:
            continue
        needle = spec.values
        if len(needle) < 4:
            continue
        for section, data in dense:
            cursor = 0
            hits = 0
            while True:
                pos = data.find(needle, cursor)
                if pos < 0:
                    break
                address = section.va + pos
                if not is_covered(address, len(needle)):
                    # CRC tables can include the crc32_table bytes at an
                    # offset (first entry zero), so references may point a
                    # few bytes earlier/later.  Normalize to the found slice.
                    func = _function_for_table(view, image, refs_map, address, len(needle))
                    raw_tables.append(ConstantTable(
                        id="", kind=spec.kind, function=func, address=address, size=len(needle),
                        endianness=image.info.endianness, values=needle,
                        hex_preview=needle[:32].hex(), matched_algorithm=spec.match_algorithm,
                        diff_from_standard=None, confidence="high",
                    ))
                    covered.append((address, address + len(needle)))
                cursor = pos + 1
                hits += 1
                if hits >= 8:
                    break

    # 2) Modified variants at referenced addresses / object symbols / Base64 runs.
    for family, fam in family_rules.items():
        baselines = [s for s in specs if s.id in {str(x) for x in fam.get("baselines", [])}]
        if not baselines:
            continue
        max_diff = {"base64": 20, "aes_sbox": 64, "sm4_sbox": 64, "crc32": 40}.get(family, 20)
        candidates: dict[int, bytes] = {}

        def add_candidate(addr: int, size: int) -> None:
            if addr in candidates:
                return
            data = image.read_va(addr, size)
            if data is not None and len(data) == size:
                candidates[addr] = data

        baseline_size = len(baselines[0].values)
        # referenced addresses and object symbols aligned near a reference
        for addr in refs_map:
            for offset in (0, -baseline_size, -baseline_size // 2):
                add_candidate(addr + offset, baseline_size)
        for sym in image.symbols:
            if sym.kind == "object" and sym.address and abs(sym.size - baseline_size) <= 16:
                add_candidate(sym.address, baseline_size)
        # Base64 printable runs (works even if the table is not reached by LEA
        # in the code we disassembled).
        if family == "base64":
            for section, data in dense:
                for run_offset, run in _printable_runs(data):
                    if len(run) > 128:
                        continue
                    for start in range(0, max(1, len(run) - 64 + 1)):
                        window = run[start : start + 64]
                        if len(window) != 64:
                            continue
                        if len(set(window)) >= 56:
                            add_candidate(section.va + run_offset + start, 64)

        # Best baseline per candidate.
        candidates_evaluated: list[tuple[int, int, BuiltinSpec, bytes]] = []
        for addr, data in candidates.items():
            if is_covered(addr, len(data)):
                continue
            best = None
            for base in baselines:
                if len(base.values) != len(data):
                    continue
                diff = sum(1 for a, b in zip(base.values, data) if a != b)
                if best is None or diff < best[0]:
                    best = (diff, base)
            if best is None:
                continue
            diff, base = best
            if diff == 0:
                # Exact standard table found at an address not covered by the
                # global search (e.g. overlapping scan); add it explicitly.
                if not is_covered(addr, len(data)):
                    func = _function_for_table(view, image, refs_map, addr, len(data))
                    raw_tables.append(ConstantTable(
                        id="", kind=base.kind, function=func, address=addr, size=len(data),
                        endianness=image.info.endianness, values=data, hex_preview=data[:32].hex(),
                        matched_algorithm=base.match_algorithm, diff_from_standard=None, confidence="high",
                    ))
                    covered.append((addr, addr + len(data)))
                continue
            if diff > max_diff:
                continue
            # Reject coincidental windows for Base64 unless they are clearly
            # a permutation of the alphabet.
            if family == "base64" and len(set(data)) < 56:
                continue
            candidates_evaluated.append((diff, addr, base, data))
        # Choose the best non-overlapping candidates for this family.
        candidates_evaluated.sort(key=lambda item: (item[0], item[1]))
        for diff, addr, base, data in candidates_evaluated:
            if is_covered(addr, len(data)):
                continue
            description, diff_count = _diff_description(base.label, base.values, data)
            func = _function_for_table(view, image, refs_map, addr, len(data))
            raw_tables.append(ConstantTable(
                id="", kind=fam.get("kind", base.kind), function=func, address=addr, size=len(data),
                endianness=image.info.endianness, values=data, hex_preview=data[:32].hex(),
                matched_algorithm=_variant_match_name(family),
                diff_from_standard=description, confidence=_confidence_for_diff(diff_count, rules),
            ))
            covered.append((addr - 24 if addr >= 24 else addr, addr + len(data) + 24))

    # 3) Referenced object symbols that look like keys / permutations / custom tables.
    for sym in image.symbols:
        if sym.kind != "object" or not sym.address:
            continue
        if not image.is_data_address(sym.address):
            continue
        size = sym.size if 16 <= sym.size <= int(rules.constants.get("max_table_size", 4096)) else 0
        lowered = sym.name.lower()
        is_named = any(token in lowered for token in ("key", "sbox", "s_box", "perm", "pbox", "table", "iv", "rcon", "constant"))
        if not size and is_named:
            size = 16 if ("key" in lowered or "iv" in lowered or "rcon" in lowered) else 256
            if "perm" in lowered or "sbox" in lowered or "s_box" in lowered or "table" in lowered:
                size = 256
        if not size or size < 16:
            continue
        data = image.read_va(sym.address, size)
        if data is None or len(data) != size:
            continue
        if is_covered(sym.address, size):
            continue
        # Symbol names are stronger evidence than "happens to be a
        # permutation": many S-boxes are bijections too.
        if "sbox" in lowered or "s_box" in lowered:
            kind, matched, conf = ("inv_sbox" if "inv" in lowered else "sbox"), None, "medium"
        elif "perm" in lowered or "pbox" in lowered:
            kind, matched, conf = "permutation", None, "medium"
        elif size == 256 and sorted(data) == list(range(256)):
            kind, matched, conf = "permutation", None, "high"
        elif "key" in lowered:
            kind, matched, conf = "xor_key", "key_material", "medium"
        elif "iv" in lowered:
            kind, matched, conf = "xor_key", "iv_material", "medium"
        elif "rcon" in lowered:
            kind, matched, conf = "round_const", "aes_rcon", "medium"
        elif "table" in lowered or "constant" in lowered:
            kind, matched, conf = "unknown", None, "low"
        else:
            continue
        raw_tables.append(ConstantTable(
            id="", kind=kind, function=sym.name, address=sym.address, size=size,
            endianness=image.info.endianness, values=data, hex_preview=data[:32].hex(),
            matched_algorithm=matched, diff_from_standard=None, confidence=conf,
        ))
        covered.append((sym.address, sym.address + size))

    # 4) Unnamed 256-byte permutation tables that are actually referenced.
    for addr in refs_map:
        if is_covered(addr, 256):
            continue
        data = image.read_va(addr, 256)
        if data is not None and len(data) == 256 and sorted(data) == list(range(256)):
            func = _function_for_table(view, image, refs_map, addr, 256)
            raw_tables.append(ConstantTable(
                id="", kind="permutation", function=func, address=addr, size=256,
                endianness=image.info.endianness, values=data, hex_preview=data[:32].hex(),
                matched_algorithm=None, diff_from_standard=None, confidence="high",
            ))
            covered.append((addr, addr + 256))

    # 5) Magic / round constants seen as immediates or 4-byte data.
    magic_found: dict[str, int] = {}
    magic_rules = rules.constants.get("magic_constants", {})
    for key, spec in magic_rules.items():
        if "value" not in spec:
            continue
        value = int(spec["value"]) & 0xFFFFFFFF
        found_at = None
        found_func = ""
        for entry in view.function_entries:
            for insn in view.instructions_in_range(entry.start, entry.end):
                if any((imm & 0xFFFFFFFF) == value for imm in insn.imm_values):
                    found_at, found_func = insn.address, entry.name
                    break
            if found_at is not None:
                break
        if found_at is None:
            needle = value.to_bytes(4, "little" if image.info.endianness == "little" else "big")
            for section, data in dense:
                pos = data.find(needle)
                if pos >= 0:
                    found_at = section.va + pos
                    found_func = _function_for_table(view, image, refs_map, found_at, 4)
                    break
        if found_at is None:
            continue
        magic_found[str(spec.get("matched_algorithm", key))] = found_at
        values = value.to_bytes(4, "little" if image.info.endianness == "little" else "big")
        if not is_covered(found_at, 4):
            raw_tables.append(ConstantTable(
                id="", kind=str(spec.get("kind", "magic")), function=found_func, address=found_at, size=4,
                endianness=image.info.endianness, values=values, hex_preview=values.hex(),
                matched_algorithm=str(spec.get("matched_algorithm", key)), diff_from_standard=None,
                confidence="high",
            ))
            covered.append((found_at, found_at + 4))

    # Sort/deduplicate and assign deterministic ids.
    unique: list[ConstantTable] = []
    seen: set[tuple[int, int, str, str | None]] = set()
    for table in sorted(raw_tables, key=lambda t: (t.address, t.kind, t.matched_algorithm or "", t.size)):
        key = (table.address, table.size, table.kind, table.matched_algorithm)
        if key in seen:
            continue
        seen.add(key)
        # Remove variants that overlap a high-confidence exact table.
        unique.append(table)
    final: list[ConstantTable] = []
    for table in unique:
        exact_overlap = any(
            other is not table and other.confidence == "high" and other.matched_algorithm not in {None}
            and table.diff_from_standard is not None
            and other.address <= table.address < other.address + other.size
            for other in unique
        )
        if exact_overlap:
            continue
        final.append(table)
    for idx, table in enumerate(final, 1):
        table.id = f"ct_{idx:04d}"
    return ConstantExtraction(tables=final, builtin_specs=specs, family_rules=family_rules,
                              magic_found=magic_found, refs=refs_map)


def find_table_by_match(extraction: ConstantExtraction, match: str) -> ConstantTable | None:
    for table in extraction.tables:
        if table.matched_algorithm == match:
            return table
    return None


def find_tables_by_kind(extraction: ConstantExtraction, kind: str) -> list[ConstantTable]:
    return [t for t in extraction.tables if t.kind == kind]
