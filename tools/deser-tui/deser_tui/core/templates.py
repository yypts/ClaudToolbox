"""Built-in and user-overridable gadget-chain templates (YAML metadata only)."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from deser_tui.core.graph import (
    FORMAT_ORDER,
    FORMATS,
    ObjectBlock,
    ObjectGraph,
    Property,
    ValueNode,
    default_format_specific,
)

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "templates"
USER_TEMPLATE_DIR = Path.home() / ".deser-tui" / "templates"
FILE_ORDER = (
    "php_chains.yaml",
    "java_chains.yaml",
    "pickle_chains.yaml",
    "ruby_chains.yaml",
    "dotnet_chains.yaml",
    "yaml_chains.yaml",
)


class TemplateError(ValueError):
    pass


@dataclass
class Template:
    id: str
    format: str
    name: str
    category: str
    framework: str
    version: str
    magic: list[str]
    placeholders: list[str]
    refs: list[str]
    description: str
    notes: str
    graph: ObjectGraph
    source: str = "builtin"
    order: int = 0

    @property
    def trigger_text(self) -> str:
        return " · ".join(self.magic) if self.magic else "（见说明）"

    @property
    def meta_text(self) -> str:
        kind = "完整链" if self.category == "full" else "骨架链"
        return f"{kind} · {self.version or '版本见说明'}"


@dataclass
class TemplateStore:
    user_dir: Path | str | None = None
    builtin_dir: Path | str | None = None
    templates: list[Template] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.builtin_dir is None:
            self.builtin_dir = BUILTIN_DIR
        if self.user_dir is None:
            self.user_dir = USER_TEMPLATE_DIR
        self.builtin_dir = Path(self.builtin_dir)
        self.user_dir = Path(self.user_dir).expanduser() if self.user_dir not in (None, False, "") else None
        self.reload()

    def reload(self) -> None:
        self.templates = []
        self.errors = []
        order = 0
        builtin_ids: dict[str, int] = {}
        for filename in FILE_ORDER:
            path = self.builtin_dir / filename
            if not path.exists():
                continue
            for raw in self._read_file(path):
                tpl = self._build_template(raw, path.name, "builtin", order)
                order += 1
                builtin_ids[tpl.id] = len(self.templates)
                self.templates.append(tpl)
        if self.user_dir and self.user_dir.is_dir():
            seen_in_user: set[str] = set()
            for path in sorted(self.user_dir.glob("*.y*ml")):
                if not path.is_file():
                    continue
                try:
                    for raw in self._read_file(path):
                        tpl = self._build_template(raw, str(path), "user", order)
                        order += 1
                        if tpl.id in builtin_ids:
                            # Override in place so tab ordering stays stable.
                            self.templates[builtin_ids[tpl.id]] = tpl
                        elif tpl.id in seen_in_user:
                            self.errors.append(f"{path.name}: 模板 id 重复 {tpl.id!r}，已忽略后者")
                        else:
                            self.templates.append(tpl)
                            seen_in_user.add(tpl.id)
                        if tpl.id not in builtin_ids:
                            builtin_ids[tpl.id] = len(self.templates) - 1
                except TemplateError as exc:
                    self.errors.append(f"{path.name}: {exc}")
        # Keep format tab order deterministic.
        fmt_rank = {fmt: i for i, fmt in enumerate(FORMAT_ORDER)}
        self.templates.sort(key=lambda t: (fmt_rank.get(t.format, 99), t.order))

    def _read_file(self, path: Path) -> list[dict[str, Any]]:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise TemplateError(f"无法读取 YAML：{exc}") from exc
        if data is None:
            return []
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if not isinstance(data, dict):
            raise TemplateError("顶层必须是映射（含 templates 列表）或模板列表")
        fmt = data.get("format")
        templates = data.get("templates", [])
        if not isinstance(templates, list):
            raise TemplateError("templates 必须是列表")
        out: list[dict[str, Any]] = []
        for item in templates:
            if not isinstance(item, dict):
                self.errors.append(f"{path.name}: 忽略非映射模板项")
                continue
            if fmt and "format" not in item:
                item = {**item, "format": fmt}
            out.append(item)
        return out

    def _build_template(self, raw: dict[str, Any], source: str, source_kind: str, order: int) -> Template:
        tid = str(raw.get("id", "")).strip()
        fmt = str(raw.get("format", "")).strip()
        name = str(raw.get("name", tid)).strip()
        if not tid:
            raise TemplateError("模板缺少 id")
        if fmt not in FORMATS:
            raise TemplateError(f"模板 {tid!r} 的 format 无效：{fmt!r}")
        blocks_raw = raw.get("blocks", [])
        if not isinstance(blocks_raw, list) or not blocks_raw:
            raise TemplateError(f"模板 {tid!r} 没有 blocks")
        blocks: list[ObjectBlock] = []
        for braw in blocks_raw:
            if not isinstance(braw, dict):
                raise TemplateError(f"模板 {tid!r} 的 block 不是映射")
            bid = str(braw.get("id", "")).strip()
            if not bid:
                raise TemplateError(f"模板 {tid!r} 的 block 缺少 id")
            class_name = str(braw.get("class", braw.get("class_name", ""))).strip()
            spec = copy.deepcopy(braw.get("format_specific", braw.get("spec", {})) or {})
            if fmt == "java":
                spec.setdefault("serialVersionUID", "")
                spec.setdefault("super_class", "")
            props_raw = braw.get("props", braw.get("properties", [])) or []
            props: list[Property] = []
            for praw in props_raw:
                if not isinstance(praw, dict):
                    raise TemplateError(f"模板 {tid!r} 的块 {bid} 有无效属性项")
                props.append(_property_from_shorthand(praw, tid))
            blocks.append(
                ObjectBlock(
                    id=bid,
                    class_name=class_name,
                    properties=props,
                    format_specific=spec,
                    notes=str(braw.get("notes", "")),
                )
            )
        root = str(raw.get("root", raw.get("root_id", blocks[0].id))).strip()
        if root not in {b.id for b in blocks}:
            raise TemplateError(f"模板 {tid!r} 的 root {root!r} 不存在")
        version = str(raw.get("format_version", "")) or ("5" if fmt == "java" else ("4.8" if fmt == "ruby" else ""))
        graph = ObjectGraph(blocks=blocks, root_id=root, format=fmt, format_version=version)
        return Template(
            id=tid,
            format=fmt,
            name=name,
            category=str(raw.get("category", "skeleton")),
            framework=str(raw.get("framework", "")),
            version=str(raw.get("version", "")),
            magic=[str(x) for x in raw.get("magic", [])],
            placeholders=[str(x) for x in raw.get("placeholders", [])],
            refs=[str(x) for x in raw.get("refs", [])],
            description=str(raw.get("description", "")).strip(),
            notes=str(raw.get("notes", "")).strip(),
            graph=graph,
            source=source_kind,
            order=order,
        )

    def by_format(self, fmt: str) -> list[Template]:
        return [t for t in self.templates if t.format == fmt]

    def get(self, template_id: str) -> Template | None:
        for t in self.templates:
            if t.id == template_id:
                return t
        return None


def _property_from_shorthand(raw: dict[str, Any], tid: str = "") -> Property:
    name = str(raw.get("name", ""))
    if "ref" in raw:
        kind = "object_ref"
        value = str(raw["ref"])
        type_tag = "object_ref"
    else:
        value = raw.get("value")
        kind = raw.get("kind")
        type_tag = raw.get("type_tag") or raw.get("type")
        if kind is None:
            kind, type_tag = _infer_kind(value, type_tag)
        else:
            kind = str(kind)
            if kind in ("string", "int", "float", "bool"):
                type_tag = type_tag or kind
                kind = "literal"
            elif kind == "literal":
                if type_tag is None:
                    type_tag = _infer_type_tag(value)
                type_tag = str(type_tag)
            elif kind == "null":
                type_tag = "null"
                value = None
            elif kind in ("bytes", "array", "map", "object_ref"):
                type_tag = type_tag or kind
                if kind == "object_ref":
                    value = str(value or "")
                elif kind == "bytes" and isinstance(value, str):
                    value = value.encode("utf-8")
            else:
                raise TemplateError(f"模板 {tid!r} 属性 {name!r} 的 kind 无效：{kind!r}")
    vis = str(raw.get("php_visibility", raw.get("visibility", "public")))
    owner = str(raw.get("owner_class", raw.get("owner", "")))
    ref_type = str(raw.get("php_ref_type", raw.get("ref_type", "R")))
    java_type = raw.get("java_type", raw.get("java"))
    signature = str(raw.get("java_signature", raw.get("signature", "")))
    if not java_type and signature:
        if signature.startswith("["):
            java_type = "["
        elif signature.startswith("L"):
            java_type = "L"
        elif signature[:1] in ("B", "C", "D", "F", "I", "J", "S", "Z"):
            java_type = signature[0]
    if not java_type:
        java_type = "L" if signature.startswith("L") or not signature else ""
    node = ValueNode(
        kind=kind,
        value=value,
        type_tag=str(type_tag or "string"),
        php_visibility=vis,
        owner_class=owner,
        php_ref_type=ref_type,
        java_type=str(java_type or "L"),
        java_signature=signature,
    )
    return Property(name=name, value=node)


def _infer_kind(value: Any, type_tag: Any = None) -> tuple[str, str]:
    if value is None:
        return "null", "null"
    if isinstance(value, bool):
        return "literal", str(type_tag or "bool")
    if isinstance(value, int):
        return "literal", str(type_tag or "int")
    if isinstance(value, float):
        return "literal", str(type_tag or "float")
    if isinstance(value, (bytes, bytearray)):
        return "bytes", str(type_tag or "bytes")
    if isinstance(value, dict):
        if set(value.keys()) == {"__ref__"}:
            return "object_ref", "object_ref"
        return "map", str(type_tag or "map")
    if isinstance(value, list):
        return "array", str(type_tag or "array")
    return "literal", str(type_tag or "string")


def _infer_type_tag(value: Any) -> str:
    return _infer_kind(value)[1]
