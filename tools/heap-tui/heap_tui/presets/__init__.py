"""Load and execute fast-layout templates from layouts.yaml.

The file uses a deliberately tiny YAML subset: a ``layouts:`` list of mappings
with scalar keys and a ``steps`` list of operation strings.  No PyYAML needed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from ..core import ops
from ..hexedit import parse_data, parse_size


@dataclass(frozen=True)
class Preset:
    id: str
    name: str
    description: str
    steps: tuple[str, ...]


def _presets_path() -> Path:
    return Path(__file__).resolve().parent / "layouts.yaml"


def _clean_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        try:
            return str(ast.literal_eval(value))
        except Exception:
            return value[1:-1]
    return value


def parse_layouts(text: str) -> list[Preset]:
    presets: list[Preset] = []
    current: dict | None = None
    in_steps = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if indent == 0:
            in_steps = False
            continue
        if indent == 2 and stripped.startswith("- "):
            if current is not None:
                presets.append(_make_preset(current))
            current = {"steps": []}
            in_steps = False
            rest = stripped[2:]
            if ":" in rest:
                key, value = rest.split(":", 1)
                current[key.strip()] = _clean_scalar(value)
            continue
        if current is None:
            continue
        if indent == 4 and ":" in stripped and not stripped.startswith("- "):
            key, value = stripped.split(":", 1)
            key = key.strip()
            if key == "steps":
                in_steps = True
            else:
                in_steps = False
                current[key] = _clean_scalar(value)
            continue
        if indent >= 6 and stripped.startswith("- "):
            current.setdefault("steps", []).append(_clean_scalar(stripped[2:]))
    if current is not None:
        presets.append(_make_preset(current))
    return presets


def _make_preset(data: dict) -> Preset:
    return Preset(
        id=str(data.get("id", "unnamed")),
        name=str(data.get("name", data.get("id", "unnamed"))),
        description=str(data.get("description", "")),
        steps=tuple(str(s) for s in data.get("steps", [])),
    )


def load_layouts(path: Path | None = None) -> list[Preset]:
    target = path or _presets_path()
    return parse_layouts(target.read_text(encoding="utf-8"))


_STEP_RE = re.compile(r"^\s*([A-Za-z_]+)\s*\((.*)\)\s*$")


def parse_step(step: str) -> tuple[str, list[str]]:
    match = _STEP_RE.match(step)
    if not match:
        raise ValueError(f"无法解析模板步骤: {step!r}")
    op = match.group(1).lower()
    raw_args = match.group(2).strip()
    if not raw_args:
        args: list[str] = []
    else:
        args = [_clean_scalar(piece) for piece in raw_args.split(",")]
    return op, args


def execute_steps(state, steps: tuple[str, ...] | list[str]) -> list[ops.OpResult]:
    results: list[ops.OpResult] = []
    for step in steps:
        try:
            op, args = parse_step(step)
        except ValueError as exc:
            results.append(ops.OpResult(False, str(exc)))
            break
        if op == "malloc":
            try:
                size = parse_size(args[0]) if args else 0
            except ValueError as exc:
                results.append(ops.OpResult(False, f"{step}: {exc}"))
                break
            result = ops.malloc(state, size)
        elif op == "free":
            result = ops.free(state, args[0]) if args else ops.OpResult(False, "free 缺少 chunk id")
        elif op in {"edit", "edit_data"}:
            if len(args) < 2:
                result = ops.OpResult(False, "edit 需要 (chunk_id, data)")
            else:
                try:
                    # Default hex unless prefixed ascii: / int:
                    mode = "hex"
                    payload = args[1]
                    if payload.lower().startswith("ascii:"):
                        mode, payload = "ascii", payload[6:]
                    elif payload.lower().startswith("int:"):
                        mode, payload = "int", payload[4:]
                    data = parse_data(payload, mode)
                    result = ops.edit(state, args[0], data)
                except ValueError as exc:
                    result = ops.OpResult(False, f"{step}: {exc}")
        elif op in {"clear_key", "clearkey"}:
            result = ops.clear_tcache_key(state, args[0]) if args else ops.OpResult(False, "clear_key 缺少 chunk id")
        else:
            result = ops.OpResult(False, f"模板包含未支持的操作: {op}")
        results.append(result)
        if not result.ok:
            break
    return results


def get_preset(preset_id: str, presets: list[Preset] | None = None) -> Preset | None:
    for preset in presets if presets is not None else load_layouts():
        if preset.id == preset_id:
            return preset
    return None
