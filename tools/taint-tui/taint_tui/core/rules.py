"""Load built-in YAML rules and merge optional user overrides."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

RULE_FILES = ("sources.yaml", "syscalls.yaml", "abi.yaml", "sinks.yaml", "packer_hints.yaml")


def _deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        out = copy.deepcopy(base)
        for key, value in override.items():
            out[key] = _deep_merge(base.get(key), value) if key in base else copy.deepcopy(value)
        return out
    # Lists and scalars from the user replace the built-in value.
    return copy.deepcopy(override)


@dataclass
class ABIProfile:
    word_size: int = 8
    arg_regs: list[str] = field(default_factory=lambda: ["rdi", "rsi", "rdx", "rcx", "r8", "r9"])
    return_reg: str = "rax"
    stack_arg_start: int = 6
    callee_stack_first_offset: int = 8
    caller_stack_base: int = 0
    caller_saved: list[str] = field(default_factory=lambda: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"])
    callee_saved: list[str] = field(default_factory=list)
    stack_pointer: str = "rsp"
    frame_pointer: str = "rbp"
    link_register: str | None = None

    @classmethod
    def from_dict(cls, data: dict) -> "ABIProfile":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


DEFAULT_ABIS: dict[str, ABIProfile] = {
    "x86_64": ABIProfile(),
    "x86": ABIProfile(
        word_size=4,
        arg_regs=[],
        return_reg="eax",
        stack_arg_start=0,
        callee_stack_first_offset=4,
        caller_saved=["eax", "ecx", "edx"],
        callee_saved=["ebx", "esi", "edi", "ebp"],
        stack_pointer="esp",
        frame_pointer="ebp",
    ),
    "aarch64": ABIProfile(
        arg_regs=[f"x{i}" for i in range(8)],
        return_reg="x0",
        stack_arg_start=8,
        callee_stack_first_offset=0,
        caller_saved=[f"x{i}" for i in range(19)] + ["x30"],
        callee_saved=[f"x{i}" for i in range(19, 30)],
        stack_pointer="sp",
        frame_pointer="x29",
        link_register="x30",
    ),
    "arm": ABIProfile(
        word_size=4,
        arg_regs=["r0", "r1", "r2", "r3"],
        return_reg="r0",
        stack_arg_start=4,
        callee_stack_first_offset=0,
        caller_saved=["r0", "r1", "r2", "r3", "r12", "lr"],
        callee_saved=["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"],
        stack_pointer="sp",
        frame_pointer="r11",
        link_register="lr",
    ),
    "mips": ABIProfile(
        word_size=4,
        arg_regs=["a0", "a1", "a2", "a3"],
        return_reg="v0",
        stack_arg_start=4,
        callee_stack_first_offset=16,
        caller_stack_base=16,
        caller_saved=["a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "v0", "v1", "ra"],
        callee_saved=["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "gp", "sp", "fp", "ra"],
        stack_pointer="sp",
        frame_pointer="fp",
        link_register="ra",
    ),
    "riscv": ABIProfile(
        arg_regs=[f"a{i}" for i in range(8)],
        return_reg="a0",
        stack_arg_start=8,
        callee_stack_first_offset=0,
        caller_saved=["ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        callee_saved=["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11"],
        stack_pointer="sp",
        frame_pointer="s0",
        link_register="ra",
    ),
}


@dataclass
class RulesBundle:
    sources: dict[str, Any]
    syscalls: dict[str, Any]
    abis: dict[str, ABIProfile]
    sinks: dict[str, Any]
    packer_hints: dict[str, Any]
    digest: str
    loaded_files: list[str] = field(default_factory=list)
    user_overrides: list[str] = field(default_factory=list)

    def source_rule(self, name: str) -> dict | None:
        rules = self.sources.get("rules", {}) or {}
        candidates = [name, name.lstrip("_"), name.lower(), name.lstrip("_").lower(), name.split("@", 1)[0]]
        for cand in candidates:
            if cand in rules:
                return rules[cand]
        return None

    def entry_rule(self, func_name: str) -> dict | None:
        rules = self.sources.get("entry_rules", {}) or {}
        for cand in (func_name, func_name.lstrip("_"), func_name.lower()):
            if cand in rules:
                return rules[cand]
        return None

    def syscall_profile(self, arch: str) -> dict:
        return (self.syscalls.get("architectures", {}) or {}).get(arch, {}) or {}

    def abi(self, arch: str) -> ABIProfile:
        return self.abis.get(arch) or ABIProfile()

    def sink_rules(self, name: str) -> list[dict]:
        rules = self.sinks.get("sinks", {}) or {}
        candidates = [name, name.lstrip("_"), name.split("@", 1)[0], name.lstrip("_").lower()]
        for cand in candidates:
            if cand in rules:
                val = rules[cand]
                return val if isinstance(val, list) else [val]
        return []

    def has_sink_rule(self, name: str) -> bool:
        return bool(self.sink_rules(name))

    def source_function_names(self) -> set[str]:
        return set((self.sources.get("rules", {}) or {}).keys())

    def sink_function_names(self) -> set[str]:
        return set((self.sinks.get("sinks", {}) or {}).keys())


def _bundled_rules_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "rules"


def load_rules(rules_dir: str | Path | None = None) -> RulesBundle:
    base_dir = _bundled_rules_dir()
    user_dir = Path(rules_dir).expanduser() if rules_dir else None
    merged: dict[str, Any] = {}
    loaded: list[str] = []
    overrides: list[str] = []
    for filename in RULE_FILES:
        key = filename.rsplit(".", 1)[0]
        data: Any = {}
        base_file = base_dir / filename
        if base_file.is_file():
            data = yaml.safe_load(base_file.read_text(encoding="utf-8")) or {}
            loaded.append(str(base_file))
        if user_dir is not None:
            user_file = user_dir / filename
            if user_file.is_file():
                try:
                    user_data = yaml.safe_load(user_file.read_text(encoding="utf-8")) or {}
                except Exception:
                    user_data = {}
                if isinstance(user_data, dict):
                    data = _deep_merge(data, user_data)
                    loaded.append(str(user_file))
                    overrides.append(str(user_file))
        merged[key] = data if isinstance(data, dict) else {}
    abis = dict(DEFAULT_ABIS)
    for arch, adata in (merged.get("abi", {}).get("architectures", {}) or {}).items():
        if isinstance(adata, dict):
            abis[str(arch)] = ABIProfile.from_dict(adata)
    canonical = json.dumps(
        {
            "sources": merged.get("sources", {}),
            "syscalls": merged.get("syscalls", {}),
            "abi": {k: {f: getattr(v, f) for f in v.__dataclass_fields__} for k, v in abis.items()},
            "sinks": merged.get("sinks", {}),
            "packer_hints": merged.get("packer_hints", {}),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return RulesBundle(
        sources=merged.get("sources", {}),
        syscalls=merged.get("syscalls", {}),
        abis=abis,
        sinks=merged.get("sinks", {}),
        packer_hints=merged.get("packer_hints", {}),
        digest=digest,
        loaded_files=loaded,
        user_overrides=overrides,
    )
