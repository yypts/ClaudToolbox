"""Format-independent structural checks on an ObjectGraph."""

from __future__ import annotations

from deser_tui.core.graph import FORMATS, ObjectGraph


def structural_errors(graph: ObjectGraph) -> list[str]:
    errors: list[str] = []
    if graph.format not in FORMATS:
        errors.append(f"不支持的格式：{graph.format!r}")
    if not graph.blocks:
        errors.append("对象图为空：请先添加块或加载模板。")
        return errors
    ids = [b.id for b in graph.blocks]
    seen: set[str] = set()
    for block_id in ids:
        if not block_id.strip():
            errors.append("存在 id 为空的块。")
        elif block_id in seen:
            errors.append(f"块 id 重复：{block_id}")
        seen.add(block_id)
    if not graph.root_id:
        errors.append("尚未设置根对象（root）。")
    elif graph.root_id not in seen:
        errors.append(f"根对象 {graph.root_id!r} 不存在。")

    for block in graph.blocks:
        for prop in block.properties:
            for target in _referenced_ids(prop.value.value, prop.value.value_type()):
                if target not in seen:
                    errors.append(f"块 {block.id} 的属性 {prop.name} 引用了不存在的块 {target!r}。")
    # Deduplicate while preserving order.
    unique: list[str] = []
    for err in errors:
        if err not in unique:
            unique.append(err)
    return unique


def structural_warnings(graph: ObjectGraph) -> list[str]:
    if not graph.blocks:
        return []
    return []


def reachable_ids(graph: ObjectGraph, include_superclasses: bool = False) -> set[str]:
    """Block ids reachable from the root through properties and nested refs."""
    by_id = {b.id: b for b in graph.blocks}
    seen: set[str] = set()
    stack = [graph.root_id] if graph.root_id in by_id else []

    def refs_from(block_id: str) -> list[str]:
        block = by_id.get(block_id)
        if block is None:
            return []
        found: list[str] = []
        for prop in block.properties:
            found.extend(_referenced_ids(prop.value.value, prop.value.value_type()))
        return found

    while stack:
        current = stack.pop()
        if current in seen or current not in by_id:
            continue
        seen.add(current)
        if include_superclasses:
            sup = by_id[current].format_specific.get("super_class")
            if isinstance(sup, str) and sup in by_id:
                stack.append(sup)
        for target in refs_from(current):
            if target not in seen:
                stack.append(target)
    return seen


def _referenced_ids(value: object, value_type: str) -> list[str]:
    out: list[str] = []
    if value_type == "object_ref":
        if isinstance(value, str) and value:
            out.append(value)
        return out
    if value_type == "array" and isinstance(value, list):
        for item in value:
            out.extend(_nested_refs(item))
    elif value_type == "map" and isinstance(value, dict):
        for item in value.values():
            out.extend(_nested_refs(item))
    return out


def _nested_refs(item: object) -> list[str]:
    if isinstance(item, dict) and set(item.keys()) == {"__ref__"}:
        return [str(item["__ref__"])]
    if isinstance(item, list):
        out: list[str] = []
        for sub in item:
            out.extend(_nested_refs(sub))
        return out
    if isinstance(item, dict):
        out = []
        for sub in item.values():
            out.extend(_nested_refs(sub))
        return out
    return []
