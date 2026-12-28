"""UI-independent workbench controller for deser-tui."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from .core.encoding import decode_byte_input, escape_byte_input
from .core.graph import (
    FORMAT_ORDER,
    FORMATS,
    VALUE_TYPES,
    ObjectBlock,
    ObjectGraph,
    Property,
    ValueNode,
    default_format_specific,
    default_graph,
    default_property_value,
)
from .core.knowledge import KnowledgeBase
from .core.serializer import GenerationResult, export_payload, generate, import_payload
from .core.templates import TemplateStore

ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")

JAVA_TYPES = ("B", "C", "D", "F", "I", "J", "S", "Z", "L", "[")

HELP_TEXT = (
    "deser-tui 是反序列化载荷的可视化构造器与知识速查层，仅用于获得授权的安全测试。\n\n"
    "• 左栏模板卡片：点击加载对象图骨架/完整链；切换到不同格式会保留各自的图。\n"
    "• 对象图：选中块或属性进行编辑；可添加/复制/删除块与属性。\n"
    "• 块编辑器：修改类名、ID、格式专属字段。\n"
    "• 属性编辑器：修改名称、值类型与值；object_ref 表示引用另一个块；"
    "数组/映射使用 JSON，内嵌引用写作 {\"__ref__\": \"obj1\"}。\n"
    "• 右侧输出：文本/反汇编、Hex、Base64 三个视图；可复制或导出。\n"
    "• 右侧下方：当前选中块的魔术方法提示，以及当前格式的过滤器绕过知识。\n"
    "• 导入：PHP 可直接粘贴 O:/C: 文本；Java 等二进制格式粘贴 Base64。\n\n"
    "边界：本工具不执行反序列化、不启动子进程、不发送网络请求，"
    "也不内置 ysoserial/phpggc 的完整链或二进制。\n\n"
    "快捷键：Ctrl+G 重新生成，Ctrl+I 导入，Ctrl+H 帮助，Ctrl+Q 退出。"
)


def normalize_jtype(raw: Any) -> str:
    text = str(raw or "").strip()
    if len(text) > 1 and text[0] in ("L", "["):
        return text[0]
    if text in JAVA_TYPES:
        return text
    return "L"


def infer_signature_for_vt(vt: str) -> str:
    return {
        "string": "Ljava/lang/String;",
        "int": "Ljava/lang/Integer;",
        "float": "Ljava/lang/Double;",
        "bool": "Ljava/lang/Boolean;",
        "bytes": "[B",
        "array": "[Ljava/lang/Object;",
        "map": "Ljava/util/HashMap;",
        "object_ref": "Ljava/lang/Object;",
        "null": "Ljava/lang/Object;",
    }.get(vt, "Ljava/lang/Object;")


def java_for_value_type(vt: str, old: ValueNode) -> tuple[str, str]:
    if vt == "string":
        return "L", "Ljava/lang/String;"
    if vt == "int":
        return "I", ""
    if vt == "float":
        return "D", ""
    if vt == "bool":
        return "Z", ""
    if vt == "bytes":
        return "[", "[B"
    if vt == "array":
        return "[", "[Ljava/lang/Object;"
    if vt == "map":
        return "L", "Ljava/util/HashMap;"
    if vt == "null":
        jt = old.java_type if old.java_type in ("L", "[") else "L"
        return jt, old.java_signature or "Ljava/lang/Object;"
    if vt == "object_ref":
        sig = old.java_signature if old.java_signature.startswith("L") else "Ljava/lang/Object;"
        return "L", sig
    return "L", "Ljava/lang/Object;"


def kind_choices() -> list[tuple[str, str]]:
    return [
        ("string", "string — 字符串"),
        ("int", "int — 整数"),
        ("float", "float — 浮点数"),
        ("bool", "bool — 布尔值"),
        ("null", "null — 空值"),
        ("bytes", "bytes — 原始字节"),
        ("array", "array — 数组/列表"),
        ("map", "map — 映射/字典"),
        ("object_ref", "object_ref — 引用其它块"),
    ]


class FormError(ValueError):
    pass


class DeserController:
    """State + mutations + view data for the payload workbench."""

    def __init__(
        self,
        template_store: TemplateStore | None = None,
        knowledge: KnowledgeBase | None = None,
    ) -> None:
        self.template_store = template_store or TemplateStore()
        self.knowledge = knowledge or KnowledgeBase()
        self.graphs: dict[str, ObjectGraph] = {fmt: default_graph(fmt) for fmt in FORMAT_ORDER}
        self.current_format = "php"
        self.selection: tuple | None = None
        self.result: GenerationResult | None = None
        self.last_export: str | None = None
        self.feedback = "就绪"
        self.output_tab = "text"
        self.magic_text = ""
        self.filters_text = ""
        self.select_default()
        self.refresh()

    @property
    def graph(self) -> ObjectGraph:
        return self.graphs[self.current_format]

    def selected_block(self) -> ObjectBlock | None:
        if not self.selection:
            return None
        try:
            return self.graph.block(self.selection[1])
        except Exception:
            return None

    # --------------------------------------------------------------- refresh
    def refresh(self, *, update_output_tab: bool = False) -> None:
        graph = self.graph
        self.result = generate(graph)
        if update_output_tab:
            result = self.result
            self.output_tab = "text" if result and result.format in ("php", "yaml") else "hex"
        self._update_hints()

    def _update_hints(self) -> None:
        block = self.selected_block()
        class_name = block.class_name if block is not None else ""
        info = self.knowledge.magic_for(self.current_format, class_name)
        triggers = info.get("triggers", []) or []
        note = str(info.get("note", "")).strip()
        if class_name:
            lines = [f"当前块：{class_name}"]
            line = "该块可能触发：" + ("、".join(triggers) if triggers else "（无数据）")
        else:
            lines = [f"当前格式：{FORMATS.get(self.current_format, self.current_format)}（未选中块）"]
            line = "该格式常见入口：" + ("、".join(triggers) if triggers else "（无数据）")
        self.magic_text = "\n".join(lines) + "\n" + line + (("\n\n" + note) if note else "")
        finfo = self.knowledge.filters_for(self.current_format)
        title = str(finfo.get("title", f"{FORMATS.get(self.current_format, self.current_format)} 过滤器与绕过提示"))
        intro = str(finfo.get("intro", "")).strip()
        parts: list[str] = [title]
        if intro:
            parts.append(intro)
        topics = finfo.get("topics", []) or []
        for topic in topics:
            name = str(topic.get("name", "")).strip()
            detail = str(topic.get("detail", "")).strip()
            bypass = str(topic.get("bypass", "")).strip()
            block_text = f"\n◆ {name}"
            if detail:
                block_text += f"\n  机制：{detail}"
            if bypass:
                block_text += f"\n  绕过提示：{bypass}"
            parts.append(block_text)
        if not topics:
            parts.append("（暂无该格式的过滤器提示）")
        self.filters_text = "\n".join(parts)

    def status_text(self) -> str:
        res = self.result
        if res is None:
            state = "未生成"
            n_warn = 0
        elif res.valid:
            state = f"成功 {len(res.data)}B"
            n_warn = len(res.warnings)
        else:
            state = f"错误 {len(res.errors)}"
            n_warn = len(res.warnings)
        fmt = FORMATS.get(self.current_format, self.current_format)
        root = self.graph.root_id or "未设置"
        return f" 格式 {fmt}  │  根 {root}  │  状态 {state}  │  警告 {n_warn}  │  仅限授权测试  │  {self.feedback}"

    def output_status_text(self) -> str:
        result = self.result
        if result is None:
            return "等待生成"
        if result.valid:
            return f"✓ 生成成功 · {len(result.data)} 字节 · {len(result.warnings)} 条警告"
        return f"✗ 无法生成 · {len(result.errors)} 个错误 · {len(result.warnings)} 条警告"

    def warnings_text(self) -> str:
        result = self.result
        if result is None:
            return ""
        lines = [f"✗ {e}" for e in result.errors] + [f"⚠ {w}" for w in result.warnings]
        if not result.valid:
            return "\n".join(lines)
        return "\n".join(f"⚠ {w}" for w in result.warnings) if result.warnings else "无警告"

    def output_views(self) -> dict[str, str]:
        result = self.result
        if result is None:
            return {"text": "", "hex": "", "b64": ""}
        return {
            "text": result.text_view,
            "hex": result.hex_preview if result.data else "",
            "b64": result.base64,
        }

    def clipboard_text(self, tab: str | None = None) -> str:
        result = self.result
        if result is None or not result.valid:
            return ""
        tab = tab or self.output_tab
        if tab == "b64":
            return result.base64
        if tab == "hex":
            return result.hex_preview
        if result.format in ("php", "yaml"):
            return result.data.decode("utf-8", errors="replace")
        return result.text_view

    # ----------------------------------------------------------- selection
    def select_default(self) -> None:
        graph = self.graph
        if graph.root_id and graph.block(graph.root_id) is not None:
            self.selection = ("block", graph.root_id)
        elif graph.blocks:
            self.selection = ("block", graph.blocks[0].id)
        else:
            self.selection = None

    def select_block(self, block_id: str) -> None:
        self.selection = ("block", block_id)

    def select_property(self, block_id: str, index: int) -> None:
        self.selection = ("property", block_id, index)

    def set_root(self, root_id: str) -> bool:
        if root_id and self.graph.block(root_id) is not None and root_id != self.graph.root_id:
            self.graph.root_id = root_id
            self.refresh()
            return True
        return False

    # ------------------------------------------------------------ format/template
    def switch_format(self, fmt: str) -> None:
        if fmt not in FORMAT_ORDER or fmt == self.current_format:
            return
        self.current_format = fmt
        self.select_default()
        self.refresh(update_output_tab=True)

    def templates_for(self, fmt: str) -> list[Any]:
        return self.template_store.by_format(fmt)

    def load_template(self, template) -> bool:
        fmt = template.format
        loaded = template.graph.clone()
        self.graphs[fmt] = loaded
        self.current_format = fmt
        self.select_default()
        self.feedback = f"已加载模板：{template.name}（{template.version or '版本见说明'}）· {len(loaded.blocks)} 个块"
        self.refresh(update_output_tab=True)
        return True

    def import_graph(self, fmt: str, text: str, base64_encoded: bool) -> bool:
        try:
            graph = import_payload(fmt, text, base64_encoded=base64_encoded)
        except Exception as exc:
            self.feedback = str(exc)
            return False
        self.graphs[fmt] = graph
        self.current_format = fmt
        self.select_default()
        self.feedback = f"已导入 {FORMATS.get(fmt, fmt)} 载荷：{len(graph.blocks)} 个块；修改后可重新生成。"
        self.refresh(update_output_tab=True)
        return True

    def export_to(self, path: str) -> bool:
        result = self.result
        if result is None or not result.valid:
            self.feedback = "当前没有可导出的生成结果"
            return False
        path = path.strip()
        if not path:
            self.feedback = "路径不能为空。"
            return False
        try:
            written = export_payload(result, path)
        except OSError as exc:
            self.feedback = f"导出失败：{exc}"
            return False
        self.last_export = written
        self.feedback = f"已导出 {len(result.data)} 字节到 {written}"
        return True

    def default_export_name(self) -> str:
        result = self.result
        suffix = result.ext if result is not None else ".bin"
        return f"deser-payload{suffix}"

    # ---------------------------------------------------------- graph view
    def graph_rows(self) -> list[tuple[tuple, str]]:
        graph = self.graph
        rows: list[tuple[tuple, str]] = [
            (("root",), f"ObjectGraph  root: {graph.root_id or '未设置'}"),
        ]
        for block in graph.blocks:
            mark = " ◆" if block.id == graph.root_id else ""
            rows.append((("block", block.id), f"{block.class_name or '(未命名)'}  {block.id}{mark}"))
            for idx, prop in enumerate(block.properties):
                label = f"    {prop.name or '(空名)'} : {prop.value.value_type()} = {prop.value.summary()}"
                rows.append((("property", block.id, idx), label))
        return rows

    def root_options(self) -> tuple[list[str], dict[str, str]]:
        graph = self.graph
        labels = ["（无）"]
        mapping = {"（无）": ""}
        for block in graph.blocks:
            label = f"{block.id} · {block.class_name or '(未命名)'}"
            if len(label) > 34:
                label = label[:33] + "…"
            if label in mapping:
                label = f"{label} ({len(mapping)})"
            labels.append(label)
            mapping[label] = block.id
        return labels, mapping

    # --------------------------------------------------------- mutations
    def add_block(self, class_name: str, block_id: str | None = None) -> str | None:
        graph = self.graph
        fmt = self.current_format
        class_name = class_name.strip()
        if not class_name:
            self.feedback = "类名不能为空"
            return None
        block_id = (block_id or graph.next_block_id()).strip()
        if not ID_RE.match(block_id):
            self.feedback = "块 ID 只能包含字母、数字、下划线和连字符，且不能以数字开头。"
            return None
        if graph.block(block_id) is not None:
            self.feedback = f"块 ID {block_id!r} 已存在"
            return None
        block = ObjectBlock(
            id=block_id,
            class_name=class_name,
            properties=[],
            format_specific=default_format_specific(fmt),
        )
        graph.blocks.append(block)
        if not graph.root_id:
            graph.root_id = block_id
        self.selection = ("block", block_id)
        self.feedback = f"已添加块 {block_id}（{class_name}）"
        self.refresh()
        return block_id

    def add_property(self, block_id: str | None = None) -> bool:
        graph = self.graph
        if block_id is None and self.selection:
            block_id = self.selection[1]
        block = graph.block(block_id) if block_id else None
        if block is None:
            self.feedback = "请先在对象图中选择一个块"
            return False
        name = graph.next_property_name(block)
        node = default_property_value(self.current_format, graph, block)
        block.properties.append(Property(name=name, value=node))
        self.selection = ("property", block.id, len(block.properties) - 1)
        self.refresh()
        return True

    def delete_property(self, block_id: str | None, index: Any) -> bool:
        block = self.graph.block(block_id) if block_id else None
        if block is None or not isinstance(index, int) or not (0 <= index < len(block.properties)):
            self.feedback = "找不到要删除的属性"
            return False
        removed = block.properties.pop(index)
        self.selection = ("block", block.id)
        self.feedback = f"已删除属性 {removed.name!r}"
        self.refresh()
        return True

    def delete_block(self, block_id: str) -> bool:
        graph = self.graph
        target = graph.block(block_id)
        if target is None:
            return False
        graph.blocks = [b for b in graph.blocks if b.id != block_id]
        if graph.root_id == block_id:
            graph.root_id = graph.blocks[0].id if graph.blocks else ""
        if self.selection and len(self.selection) > 1 and self.selection[1] == block_id:
            self.select_default()
        elif self.selection is None:
            self.select_default()
        self.feedback = f"已删除块 {block_id}（其它块对它的引用会显示为校验错误）"
        self.refresh()
        return True

    def duplicate_block(self, block_id: str) -> str | None:
        graph = self.graph
        source = graph.block(block_id)
        if source is None:
            return None
        new_id = graph.next_block_id()
        clone = copy.deepcopy(source)
        clone.id = new_id
        if clone.format_specific.get("super_class") == block_id:
            clone.format_specific["super_class"] = ""
        graph.blocks.append(clone)
        self.selection = ("block", new_id)
        self.feedback = f"已复制为块 {new_id}"
        self.refresh()
        return new_id

    def rename_block(self, old_id: str, new_id: str) -> bool:
        graph = self.graph
        block = graph.block(old_id)
        if block is None:
            return False
        if old_id == new_id:
            return True
        if not ID_RE.match(new_id):
            self.feedback = "块 ID 只能包含字母、数字、下划线和连字符，且不能以数字开头。"
            return False
        if graph.block(new_id) is not None:
            self.feedback = f"块 ID {new_id!r} 已存在"
            return False
        block.id = new_id
        if graph.root_id == old_id:
            graph.root_id = new_id
        for b in graph.blocks:
            if b.format_specific.get("super_class") == old_id:
                b.format_specific["super_class"] = new_id
            for prop in b.properties:
                prop.value = _rename_refs(prop.value, old_id, new_id)
        if self.selection and len(self.selection) > 1 and self.selection[1] == old_id:
            self.selection = (self.selection[0], new_id, *self.selection[2:])
        self.feedback = f"块已重命名：{old_id} → {new_id}"
        return True

    # ----------------------------------------------------------- block form
    def block_form_values(self) -> dict[str, Any]:
        block = self.selected_block()
        if block is None:
            return {}
        spec = dict(block.format_specific or {})
        fmt = self.current_format
        values: dict[str, Any] = {
            "id": block.id,
            "class_name": block.class_name,
            "notes": block.notes,
            "fmt": fmt,
        }
        if fmt == "java":
            values["uid"] = str(spec.get("serialVersionUID", ""))
            values["super_class"] = str(spec.get("super_class", ""))
        elif fmt == "php":
            values["serializable"] = bool(spec.get("serializable", False))
            values["serialized_output"] = str(spec.get("serialized_output", "{SERIALIZE_OUTPUT}"))
        elif fmt == "pickle":
            values["mode"] = str(spec.get("mode", "reduce"))
            values["protocol"] = str(spec.get("protocol", 0))
            values["callable_module"] = str(spec.get("callable_module", ""))
            values["callable_name"] = str(spec.get("callable_name", ""))
            values["args"] = json.dumps(spec.get("args", []), ensure_ascii=False, indent=2)
            state = spec.get("state")
            values["state"] = "" if state is None else json.dumps(state, ensure_ascii=False, indent=2)
            values["opcode_source"] = str(spec.get("opcode_source", ""))
        elif fmt == "dotnet":
            values["base_payload_base64"] = str(spec.get("base_payload_base64", ""))
            values["replacements"] = json.dumps(spec.get("replacements", {}), ensure_ascii=False, indent=2)
        elif fmt == "yaml":
            values["module"] = str(spec.get("module", ""))
            values["yaml_kind"] = str(spec.get("yaml_kind", "object"))
            values["args"] = json.dumps(spec.get("args", []), ensure_ascii=False, indent=2)
        return values

    def update_block(self, *, new_id: str, class_name: str, **fields: Any) -> bool:
        block = self.selected_block()
        graph = self.graph
        if block is None or graph is None:
            return False
        try:
            raw_id = str(new_id or "").strip()
            if not raw_id:
                raise FormError("块 ID 不能为空。")
            if not ID_RE.match(raw_id):
                raise FormError("块 ID 只能包含字母、数字、下划线和连字符，且不能以数字开头。")
            if raw_id != block.id and graph.block(raw_id) is not None:
                raise FormError(f"块 ID {raw_id!r} 已存在。")
            class_name = str(class_name or "").strip()
            if not class_name:
                raise FormError("类名不能为空。")
            spec = dict(block.format_specific or {})
            fmt = graph.format
            if fmt == "php":
                if fields.get("serializable"):
                    spec["serializable"] = True
                    spec["serialized_output"] = fields.get("serialized_output") or "{SERIALIZE_OUTPUT}"
                    spec.setdefault("serialized_encoding", "utf-8")
                else:
                    spec.pop("serializable", None)
                    spec.pop("serialized_output", None)
                    spec.pop("serialized_encoding", None)
            elif fmt == "java":
                spec["serialVersionUID"] = str(fields.get("uid", "")).strip()
                spec["super_class"] = str(fields.get("super_class", "")).strip()
            elif fmt == "pickle":
                mode = str(fields.get("mode", spec.get("mode", "reduce")))
                if mode not in ("reduce", "opcode"):
                    raise FormError("pickle 模式无效。")
                spec["mode"] = mode
                try:
                    spec["protocol"] = int(str(fields.get("protocol", spec.get("protocol", 0))))
                except ValueError as exc:
                    raise FormError("pickle 协议版本无效。") from exc
                if mode == "reduce":
                    spec["callable_module"] = str(fields.get("callable_module", "")).strip()
                    spec["callable_name"] = str(fields.get("callable_name", "")).strip()
                    args_text = str(fields.get("args", ""))
                    try:
                        args = json.loads(args_text) if args_text.strip() else []
                    except json.JSONDecodeError as exc:
                        raise FormError(f"args 不是有效 JSON：{exc.msg}（行 {exc.lineno}）") from exc
                    if not isinstance(args, list):
                        raise FormError("args 必须是 JSON 数组。")
                    spec["args"] = args
                    state_text = str(fields.get("state", ""))
                    if not state_text.strip():
                        spec["state"] = None
                    else:
                        try:
                            spec["state"] = json.loads(state_text)
                        except json.JSONDecodeError as exc:
                            raise FormError(f"state 不是有效 JSON：{exc.msg}（行 {exc.lineno}）") from exc
                else:
                    spec["opcode_source"] = str(fields.get("opcode_source", ""))
            elif fmt == "dotnet":
                spec["base_payload_base64"] = "".join(str(fields.get("base_payload_base64", "")).split())
                repl_text = str(fields.get("replacements", ""))
                if not repl_text.strip():
                    spec["replacements"] = {}
                else:
                    try:
                        repl = json.loads(repl_text)
                    except json.JSONDecodeError as exc:
                        raise FormError(f"replacements 不是有效 JSON：{exc.msg}（行 {exc.lineno}）") from exc
                    if not isinstance(repl, dict):
                        raise FormError("replacements 必须是 JSON 对象。")
                    spec["replacements"] = {str(k): str(v) for k, v in repl.items()}
            elif fmt == "yaml":
                spec["module"] = str(fields.get("module", "")).strip()
                ykind = str(fields.get("yaml_kind", spec.get("yaml_kind", "object")))
                if ykind not in ("object", "apply", "new", "name"):
                    raise FormError("YAML 标签类型无效。")
                spec["yaml_kind"] = ykind
                if ykind == "apply":
                    args_text = str(fields.get("args", ""))
                    try:
                        args = json.loads(args_text) if args_text.strip() else []
                    except json.JSONDecodeError as exc:
                        raise FormError(f"apply 参数不是有效 JSON：{exc.msg}（行 {exc.lineno}）") from exc
                    if not isinstance(args, list):
                        raise FormError("apply 参数必须是 JSON 数组。")
                    spec["args"] = args
            block.class_name = class_name
            block.format_specific = spec
            if raw_id != block.id and not self.rename_block(block.id, raw_id):
                return False
            self.feedback = f"已更新块 {block.id}"
            self.refresh()
            return True
        except FormError as exc:
            self.feedback = str(exc)
            return False

    # -------------------------------------------------------- property form
    def property_form_values(self) -> dict[str, Any]:
        if not self.selection or self.selection[0] != "property" or len(self.selection) < 3:
            return {}
        block = self.graph.block(self.selection[1])
        index = self.selection[2]
        if block is None or not isinstance(index, int) or not (0 <= index < len(block.properties)):
            return {}
        prop = block.properties[index]
        node = prop.value
        vt = node.value_type()
        if vt == "bool":
            value_text = "true" if node.value else "false"
        elif vt == "bytes":
            raw = node.value if isinstance(node.value, (bytes, bytearray)) else str(node.value).encode("utf-8")
            value_text = escape_byte_input(bytes(raw))
        elif vt == "array":
            value_text = json.dumps(node.value if isinstance(node.value, list) else [], ensure_ascii=False, indent=2)
        elif vt == "map":
            value_text = json.dumps(node.value if isinstance(node.value, dict) else {}, ensure_ascii=False, indent=2)
        elif vt == "object_ref":
            value_text = str(node.value or "")
        elif vt == "null":
            value_text = ""
        else:
            value_text = "" if node.value is None else str(node.value)
        ref_options = [f"{b.id} · {b.class_name}" for b in self.graph.blocks]
        ref_map = {f"{b.id} · {b.class_name}": b.id for b in self.graph.blocks}
        return {
            "fmt": self.current_format,
            "block_label": f"块 {block.id} · {block.class_name}",
            "name": prop.name,
            "vt": vt,
            "value_text": value_text,
            "type_tag": node.type_tag,
            "php_visibility": node.php_visibility,
            "owner_class": node.owner_class,
            "php_ref_type": node.php_ref_type,
            "java_type": node.java_type,
            "java_signature": node.java_signature,
            "ref_options": ref_options,
            "ref_labels": [label for label in ref_map if ref_map[label] == value_text] or ref_options,
        }

    def update_property(
        self,
        *,
        name: str,
        vt: str,
        value_text: str,
        php_visibility: str = "public",
        owner_class: str = "",
        php_ref_type: str = "R",
        java_type: str = "L",
        java_signature: str = "",
        kind_changed: bool = False,
    ) -> bool:
        if not self.selection or self.selection[0] != "property" or len(self.selection) < 3:
            return False
        block = self.graph.block(self.selection[1])
        index = self.selection[2]
        if block is None or not isinstance(index, int) or not (0 <= index < len(block.properties)):
            return False
        prop = block.properties[index]
        graph = self.graph
        fmt = graph.format
        try:
            name = str(name or "")
            if not name:
                raise FormError("属性名不能为空。")
            if vt not in VALUE_TYPES:
                raise FormError(f"未知值类型：{vt}")
            old = prop.value
            if kind_changed and vt != old.value_type():
                node = self._node_for_kind(old, vt, graph, block)
            else:
                node = self._node_from_form(old, vt, value_text, fmt, php_visibility, owner_class, php_ref_type, java_type, java_signature)
            prop.name = name
            prop.value = node
            self.feedback = f"已更新属性 {name}（{vt}）"
            self.refresh()
            return True
        except FormError as exc:
            self.feedback = str(exc)
            return False

    def _node_for_kind(self, old: ValueNode, vt: str, graph: ObjectGraph, block: ObjectBlock) -> ValueNode:
        node = ValueNode(kind="literal", type_tag="string")
        node.php_visibility = old.php_visibility
        node.owner_class = old.owner_class
        node.php_ref_type = old.php_ref_type
        node.java_type = old.java_type
        node.java_signature = old.java_signature
        defaults = {
            "string": ("literal", "", "string"), "int": ("literal", 0, "int"),
            "float": ("literal", 0.0, "float"), "bool": ("literal", False, "bool"),
            "null": ("null", None, "null"), "bytes": ("bytes", b"", "bytes"),
            "array": ("array", [], "array"), "map": ("map", {}, "map"),
        }
        if vt in defaults:
            node.kind, node.value, node.type_tag = defaults[vt]
        elif vt == "object_ref":
            target = next((b.id for b in graph.blocks if b.id != block.id), block.id)
            node.kind, node.value, node.type_tag = "object_ref", target, "object_ref"
        if graph.format == "php":
            node.php_ref_type = "R" if vt != "object_ref" else node.php_ref_type
        elif graph.format == "java":
            node.java_type, node.java_signature = java_for_value_type(vt, old)
        return node

    def _node_from_form(
        self,
        old: ValueNode,
        vt: str,
        value_text: str,
        fmt: str,
        php_visibility: str = "public",
        owner_class: str = "",
        php_ref_type: str = "R",
        java_type: str = "L",
        java_signature: str = "",
    ) -> ValueNode:
        node = ValueNode(kind="literal", value=None, type_tag="string")
        node.php_visibility = old.php_visibility
        node.owner_class = old.owner_class
        node.php_ref_type = old.php_ref_type
        node.java_type = old.java_type
        node.java_signature = old.java_signature
        if vt == "string":
            node.kind, node.type_tag, node.value = "literal", "string", str(value_text or "")
        elif vt == "int":
            raw = str(value_text or "").strip()
            try:
                node.value = int(raw, 0)
            except ValueError:
                try:
                    node.value = int(raw, 10)
                except ValueError as exc:
                    raise FormError(f"整数无效：{raw!r}") from exc
            node.kind, node.type_tag = "literal", "int"
        elif vt == "float":
            raw = str(value_text or "").strip()
            try:
                node.value = float(raw)
            except ValueError as exc:
                raise FormError(f"浮点数无效：{raw!r}") from exc
            node.kind, node.type_tag = "literal", "float"
        elif vt == "bool":
            node.kind, node.type_tag = "literal", "bool"
            node.value = str(value_text or "false").strip().lower() == "true"
        elif vt == "null":
            node.kind, node.type_tag, node.value = "null", "null", None
        elif vt == "bytes":
            node.kind, node.type_tag, node.value = "bytes", "bytes", decode_byte_input(str(value_text or ""))
        elif vt == "array":
            text = str(value_text or "")
            try:
                value = json.loads(text) if text.strip() else []
            except json.JSONDecodeError as exc:
                raise FormError(f"数组 JSON 无效：{exc.msg}（行 {exc.lineno} 列 {exc.colno}）") from exc
            if not isinstance(value, list):
                raise FormError("值类型为 array 时，JSON 必须是数组 []。")
            node.kind, node.type_tag, node.value = "array", "array", value
        elif vt == "map":
            text = str(value_text or "")
            try:
                value = json.loads(text) if text.strip() else {}
            except json.JSONDecodeError as exc:
                raise FormError(f"映射 JSON 无效：{exc.msg}（行 {exc.lineno} 列 {exc.colno}）") from exc
            if not isinstance(value, dict):
                raise FormError("值类型为 map 时，JSON 必须是对象 {}。")
            node.kind, node.type_tag, node.value = "map", "map", value
        elif vt == "object_ref":
            target = str(value_text or "").strip()
            if not target:
                raise FormError("请选择要引用的块；若还没有其它块，请先添加块。")
            node.kind, node.type_tag, node.value = "object_ref", "object_ref", target
        else:
            raise FormError(f"未知值类型：{vt}")
        if fmt == "php":
            vis = php_visibility if php_visibility in ("public", "protected", "private") else "public"
            node.php_visibility = vis
            node.owner_class = owner_class.strip()
            if vt == "object_ref":
                node.php_ref_type = php_ref_type if php_ref_type in ("R", "r") else "R"
            else:
                node.php_ref_type = "R"
        elif fmt == "java":
            jt = normalize_jtype(java_type)
            node.java_type = jt
            if jt in ("L", "["):
                node.java_signature = java_signature.strip() or infer_signature_for_vt(vt)
            else:
                node.java_signature = ""
        return node


def _rename_refs(node: ValueNode, old: str, new: str) -> ValueNode:
    if node.kind == "object_ref" and node.value == old:
        node.value = new
    if node.kind in ("array", "map"):
        node.value = _rename_nested(node.value, old, new)
    return node


def _rename_nested(value: Any, old: str, new: str) -> Any:
    if isinstance(value, dict):
        if set(value.keys()) == {"__ref__"} and str(value["__ref__"]) == old:
            return {"__ref__": new}
        return {k: _rename_nested(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [_rename_nested(v, old, new) for v in value]
    return value
