"""Qt 6 (PySide6) desktop GUI for deser-tui."""

from __future__ import annotations

from .qt_support import Qt

import json
from pathlib import Path
from typing import Any

from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit,
    QScrollArea, QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout,
    ensure_qapp, fit_window, make_button,
)
from .controller import (
    FORMATS, FORMAT_ORDER, HELP_TEXT, DeserController, kind_choices,
)
from .core.knowledge import KnowledgeBase
from .core.templates import TemplateStore

FORMAT_TAB_NAMES = {"php": "PHP", "java": "Java", "pickle": "Pickle", "ruby": "Ruby", "dotnet": ".NET", "yaml": "YAML"}


class DeserGuiApp(QMainWindow):
    def __init__(self, template_store: TemplateStore | None = None, knowledge: KnowledgeBase | None = None) -> None:
        self._qapp = ensure_qapp("deser-tui")
        super().__init__()
        self.controller = DeserController(template_store, knowledge)
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._editor_widgets: dict[str, QWidget] = {}
        self._editor_mode = "empty"
        self.setWindowTitle("deser-tui")
        fit_window(self, 1640, 940)
        self._build_ui()
        self._refresh_all()
        warnings = []
        if self.controller.template_store.errors:
            warnings.append("模板加载有警告：" + "；".join(self.controller.template_store.errors[:2]))
        if self.controller.knowledge.errors:
            warnings.append("知识库加载有警告：" + "；".join(self.controller.knowledge.errors[:2]))
        if warnings:
            self.controller.feedback = " / ".join(warnings)

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)

        top = QFrame(); top.setObjectName("panel")
        tl = QHBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6)
        brand = QLabel("deser-tui"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        tl.addWidget(brand)
        tag = QLabel("反序列化载荷构造器 · 对象图可视化 · 仅限授权测试"); tag.setStyleSheet(f"color: {MUTED};")
        tl.addWidget(tag, 1)
        tl.addWidget(make_button("导入 Ctrl+I", self.open_import))
        tl.addWidget(make_button("帮助 Ctrl+H", self.show_help))
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # templates
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(310)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        t = QLabel("模板库"); t.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); ll.addWidget(t)
        hint = QLabel("点击卡片加载。导入：PHP 文本 / Java 等 Base64。"); hint.setWordWrap(True)
        hint.setStyleSheet(f"color: {MUTED};"); ll.addWidget(hint)
        self.template_tabs = QTabWidget()
        self.template_lists: dict[str, QListWidget] = {}
        for fmt in FORMAT_ORDER:
            w = QListWidget(); w.setUniformItemSizes(True)
            w.itemClicked.connect(lambda item, f=fmt: self._load_template_item(item))
            self.template_lists[fmt] = w
            self.template_tabs.addTab(w, FORMAT_TAB_NAMES.get(fmt, fmt))
        self.template_tabs.currentChanged.connect(self._on_template_tab)
        ll.addWidget(self.template_tabs, 1)
        splitter.addWidget(left)

        # graph
        graph_col = QFrame(); graph_col.setObjectName("panel"); graph_col.setMinimumWidth(280)
        gl = QVBoxLayout(graph_col); gl.setContentsMargins(6, 6, 6, 6)
        gh = QHBoxLayout()
        gt = QLabel("对象图"); gt.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); gh.addWidget(gt, 1)
        gh.addWidget(make_button("＋块", self.open_add_block))
        gl.addLayout(gh)
        root_row = QHBoxLayout(); root_row.addWidget(QLabel("根"))
        self.root_combo = QComboBox(); self.root_combo.currentIndexChanged.connect(self._on_root_changed)
        root_row.addWidget(self.root_combo, 1); gl.addLayout(root_row)
        actions = QHBoxLayout()
        actions.addWidget(make_button("＋属性", self._on_add_property))
        actions.addWidget(make_button("复制块", self._on_duplicate_block))
        actions.addWidget(make_button("删除块", self._on_delete_block, danger=True))
        gl.addLayout(actions)
        self.graph_list = QListWidget(); self.graph_list.setUniformItemSizes(True)
        self.graph_list.itemClicked.connect(self._on_graph_row)
        gl.addWidget(self.graph_list, 1)
        splitter.addWidget(graph_col)

        # editor
        editor_col = QFrame(); editor_col.setObjectName("panel"); editor_col.setMinimumWidth(320)
        el = QVBoxLayout(editor_col); el.setContentsMargins(6, 6, 6, 6)
        et = QLabel("属性编辑器"); et.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); el.addWidget(et)
        self.editor_sub = QLabel(""); self.editor_sub.setStyleSheet(f"color: {MUTED};"); self.editor_sub.setWordWrap(True)
        el.addWidget(self.editor_sub)
        self.editor_scroll = QScrollArea(); self.editor_scroll.setWidgetResizable(True)
        self.editor_container = QWidget(); self.editor_layout = QVBoxLayout(self.editor_container)
        self.editor_layout.setAlignment(Qt.AlignmentFlag.AlignTop); self.editor_layout.setSpacing(4)
        self.editor_scroll.setWidget(self.editor_container); el.addWidget(self.editor_scroll, 1)
        self.editor_error = QLabel(""); self.editor_error.setWordWrap(True); self.editor_error.setStyleSheet(f"color: {ERR};")
        el.addWidget(self.editor_error)
        splitter.addWidget(editor_col)

        # output
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(380)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        rt = QLabel("生成结果"); rt.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); rl.addWidget(rt)
        self.output_status = QLabel("等待生成"); self.output_status.setStyleSheet(f"color: {MUTED};"); rl.addWidget(self.output_status)
        self.output_tabs = QTabWidget()
        self.output_boxes: dict[str, QPlainTextEdit] = {}
        for key, title in (("text", "文本/反汇编"), ("hex", "Hex"), ("b64", "Base64")):
            box = QPlainTextEdit(); box.setReadOnly(True)
            self.output_boxes[key] = box
            self.output_tabs.addTab(box, title)
        self.output_tabs.currentChanged.connect(self._on_output_tab)
        rl.addWidget(self.output_tabs, 1)
        out_actions = QHBoxLayout()
        out_actions.addWidget(make_button("复制", self.copy_current))
        out_actions.addWidget(make_button("复制B64", self.copy_b64))
        out_actions.addWidget(make_button("导出", self.open_export))
        out_actions.addWidget(make_button("重算 Ctrl+G", self.regenerate))
        rl.addLayout(out_actions)
        self.warning_label = QLabel(""); self.warning_label.setWordWrap(True)
        rl.addWidget(self.warning_label)
        self.hint_tabs = QTabWidget()
        self.hint_magic_box = QPlainTextEdit(); self.hint_magic_box.setReadOnly(True)
        self.hint_filters_box = QPlainTextEdit(); self.hint_filters_box.setReadOnly(True)
        self.hint_tabs.addTab(self.hint_magic_box, "魔术方法提示")
        self.hint_tabs.addTab(self.hint_filters_box, "过滤器/绕过")
        rl.addWidget(self.hint_tabs, 1)
        splitter.addWidget(right)
        splitter.setSizes([320, 300, 360, 480])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)
        self._bind_shortcuts()

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+G", self.regenerate),
            ("Ctrl+I", self.open_import), ("Ctrl+H", self.show_help),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # ------------------------------------------------------------- actions
    def regenerate(self) -> None:
        self.controller.refresh()
        self.controller.feedback = "已重新校验并生成"
        self._refresh_all()

    def _on_template_tab(self, index: int) -> None:
        if self._syncing:
            return
        fmt = FORMAT_ORDER[index] if 0 <= index < len(FORMAT_ORDER) else None
        if fmt and fmt != self.controller.current_format:
            self.controller.switch_format(fmt)
            self._refresh_all()

    def _load_template_item(self, item: QListWidgetItem) -> None:
        template = item.data(0x0100)
        if template is not None:
            self.controller.load_template(template)
            self._refresh_all()

    def _on_root_changed(self, index: int) -> None:
        if self._syncing or index < 0:
            return
        root_id = self.root_combo.itemData(index) or ""
        if self.controller.set_root(root_id):
            self._refresh_all()

    def _on_graph_row(self, item: QListWidgetItem) -> None:
        key = item.data(0x0100)
        if not isinstance(key, tuple):
            return
        if key[0] == "block":
            self.controller.select_block(key[1])
        elif key[0] == "property":
            self.controller.select_property(key[1], key[2])
        else:
            self.controller.select_default()
        self.controller.refresh()
        self._refresh_all()

    def _on_add_property(self) -> None:
        if self.controller.add_property():
            self._refresh_all()

    def _on_duplicate_block(self) -> None:
        block = self.controller.selected_block()
        if block is not None and self.controller.duplicate_block(block.id):
            self._refresh_all()

    def _on_delete_block(self) -> None:
        block = self.controller.selected_block()
        if block is not None and self.controller.delete_block(block.id):
            self._refresh_all()

    def _on_delete_property(self, block_id: str, index: int) -> None:
        if self.controller.delete_property(block_id, index):
            self._refresh_all()

    def _copy(self, text: str) -> bool:
        if not text:
            self.controller.feedback = "没有可复制的内容（请先生成成功）"
            self._refresh_status(); return False
        self._qapp.clipboard().setText(text)
        return True

    def copy_current(self) -> None:
        text = self.controller.clipboard_text()
        if self._copy(text):
            self.controller.feedback = f"已复制当前视图（{len(text)} 字符）"
        self._refresh_status()

    def copy_b64(self) -> None:
        text = self.controller.clipboard_text("b64")
        if self._copy(text):
            self.controller.feedback = f"已复制 Base64（{len(text)} 字符）"
        self._refresh_status()

    def _on_output_tab(self, index: int) -> None:
        if self._syncing:
            return
        self.controller.output_tab = ["text", "hex", "b64"][max(0, min(2, index))]

    # ------------------------------------------------------------- dialogs
    def open_add_block(self) -> None:
        graph = self.controller.graph
        dialog = QDialog(self); dialog.setWindowTitle("添加块"); dialog.resize(460, 230)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel("块 ID"))
        id_edit = QLineEdit(graph.next_block_id()); layout.addWidget(id_edit)
        layout.addWidget(QLabel("类名"))
        class_edit = QLineEdit(); class_edit.setPlaceholderText("完整类名 / 命名空间"); layout.addWidget(class_edit)
        layout.addWidget(QLabel(f"格式：{FORMATS.get(self.controller.current_format, self.controller.current_format)}"))
        error = QLabel(""); error.setStyleSheet(f"color: {ERR};"); layout.addWidget(error)
        row = QHBoxLayout(); row.addStretch(1); row.addWidget(make_button("取消", dialog.reject))
        def confirm():
            added = self.controller.add_block(class_edit.text().strip(), id_edit.text().strip())
            if added is None:
                error.setText(self.controller.feedback); return
            dialog.accept(); self._refresh_all()
        row.addWidget(make_button("添加", confirm, primary=True)); layout.addLayout(row)
        dialog.exec()

    def open_import(self) -> None:
        dialog = QDialog(self); dialog.setWindowTitle("导入已有载荷"); dialog.resize(760, 560)
        layout = QVBoxLayout(dialog)
        head = QLabel("导入已有载荷"); head.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); layout.addWidget(head)
        hint = QLabel("粘贴已有载荷并反向解析为可编辑对象图。Java 等二进制格式请粘贴 Base64；PHP 可直接粘贴 O:/C: 序列化文本。解析不会执行载荷。")
        hint.setWordWrap(True); hint.setStyleSheet(f"color: {MUTED};"); layout.addWidget(hint)
        row = QHBoxLayout()
        fmt_combo = QComboBox()
        for fmt in FORMAT_ORDER:
            fmt_combo.addItem(FORMATS[fmt], fmt)
        idx = fmt_combo.findData(self.controller.current_format)
        if idx >= 0: fmt_combo.setCurrentIndex(idx)
        row.addWidget(fmt_combo, 1)
        b64_check = QCheckBox("Base64 输入")
        if self.controller.current_format in ("java", "pickle", "ruby", "dotnet"):
            b64_check.setChecked(True)
        row.addWidget(b64_check)
        layout.addLayout(row)
        def on_fmt(_i):
            b64_check.setChecked(fmt_combo.currentData() in ("java", "pickle", "ruby", "dotnet"))
        fmt_combo.currentIndexChanged.connect(on_fmt)
        box = QPlainTextEdit(); layout.addWidget(box, 1)
        error = QLabel(""); error.setStyleSheet(f"color: {ERR};"); error.setWordWrap(True); layout.addWidget(error)
        buttons = QHBoxLayout(); buttons.addStretch(1); buttons.addWidget(make_button("取消", dialog.reject))
        def confirm():
            text = box.toPlainText()
            if not text.strip():
                error.setText("请粘贴载荷内容。"); return
            if self.controller.import_graph(fmt_combo.currentData() or "php", text, b64_check.isChecked()):
                dialog.accept(); self._refresh_all()
            else:
                error.setText(self.controller.feedback)
        buttons.addWidget(make_button("解析并加载", confirm, primary=True)); layout.addLayout(buttons)
        dialog.exec()

    def open_export(self) -> None:
        result = self.controller.result
        if result is None or not result.valid:
            self.controller.feedback = "当前没有可导出的生成结果"; self._refresh_status(); return
        dialog = QDialog(self); dialog.setWindowTitle("导出载荷字节"); dialog.resize(540, 220)
        layout = QVBoxLayout(dialog)
        layout.addWidget(QLabel("导出载荷字节"))
        layout.addWidget(QLabel("输入保存路径（支持 ~ 展开；不存在的父目录会自动创建）。"))
        path_edit = QLineEdit(self.controller.default_export_name()); layout.addWidget(path_edit)
        error = QLabel(""); error.setStyleSheet(f"color: {ERR};"); layout.addWidget(error)
        buttons = QHBoxLayout(); buttons.addStretch(1); buttons.addWidget(make_button("取消", dialog.reject))
        def confirm():
            if not path_edit.text().strip():
                error.setText("路径不能为空。"); return
            if self.controller.export_to(path_edit.text()):
                dialog.accept(); self._refresh_all()
            else:
                error.setText(self.controller.feedback)
        buttons.addWidget(make_button("导出", confirm, primary=True)); layout.addLayout(buttons)
        dialog.exec()

    def show_help(self) -> None:
        dialog = QDialog(self); dialog.setWindowTitle("deser-tui 使用说明与边界"); dialog.resize(820, 620)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit(); box.setReadOnly(True); box.setPlainText(HELP_TEXT)
        layout.addWidget(box, 1)
        layout.addWidget(make_button("关闭", dialog.accept, primary=True))
        dialog.exec()

    # --------------------------------------------------------------- editor
    def _add_entry(self, key: str, value: str) -> QLineEdit:
        edit = QLineEdit(value); self._editor_widgets[key] = edit; self.editor_layout.addWidget(edit); return edit

    def _add_textbox(self, key: str, value: str, height: int = 90) -> QPlainTextEdit:
        box = QPlainTextEdit(); box.setMaximumHeight(height); box.setPlainText(value)
        self._editor_widgets[key] = box; self.editor_layout.addWidget(box); return box

    def _add_combo(self, key: str, values: list[str], current: str, *, on_change=None) -> QComboBox:
        combo = QComboBox(); combo.addItems(values or [""])
        if current in values:
            combo.setCurrentText(current)
        if on_change is not None:
            combo.currentTextChanged.connect(on_change)
        self._editor_widgets[key] = combo; self.editor_layout.addWidget(combo); return combo

    def _label(self, text: str) -> None:
        label = QLabel(text); label.setStyleSheet(f"color: {MUTED};"); label.setWordWrap(True)
        self.editor_layout.addWidget(label)

    def _render_editor(self) -> None:
        clear_layout(self.editor_layout)
        self._editor_widgets = {}
        ctrl = self.controller
        selection = ctrl.selection
        if not selection:
            self._editor_mode = "empty"
            self.editor_sub.setText("")
            hint = QLabel("选择块或属性开始编辑\n\n从模板库加载链，或在对象图中点击“＋块”。可直接修改块 ID、类名与格式专属字段；选中属性可切换值类型并填写值。")
            hint.setWordWrap(True); hint.setStyleSheet(f"color: {MUTED};")
            self.editor_layout.addWidget(hint)
            return
        if selection[0] == "block":
            block = ctrl.selected_block()
            if block is None:
                self._editor_mode = "empty"; return
            self._editor_mode = "block"
            self.editor_sub.setText(f"格式 {FORMATS.get(ctrl.current_format, ctrl.current_format)} · 块 {block.id}")
            self._build_block_form(block)
            return
        values = ctrl.property_form_values()
        if not values:
            self._editor_mode = "empty"; return
        self._editor_mode = "property"
        self.editor_sub.setText(values["block_label"])
        self._build_property_form(values)

    def _build_block_form(self, block) -> None:
        values = self.controller.block_form_values()
        fmt = values.get("fmt", self.controller.current_format)
        self._label("块 ID（唯一）"); self._add_entry("id", values.get("id", ""))
        self._label("类名"); self._add_entry("class_name", values.get("class_name", ""))
        if block.notes:
            self._label("备注：" + block.notes)
        if fmt == "java":
            self._label("serialVersionUID（留空 = 0，并给出警告）"); self._add_entry("uid", values.get("uid", ""))
            self._label("父类块 ID 或类名"); self._add_entry("super_class", values.get("super_class", ""))
        elif fmt == "php":
            cb = QCheckBox("C: Serializable 自定义格式（不输出属性）")
            cb.setChecked(bool(values.get("serializable")))
            self._editor_widgets["serializable"] = cb; self.editor_layout.addWidget(cb)
            self._label("Serializable::serialize() 原始内容（占位符需替换）")
            self._add_textbox("serialized_output", values.get("serialized_output", "{SERIALIZE_OUTPUT}"), 70)
        elif fmt == "pickle":
            self._label("模式")
            self._add_combo("mode", ["reduce", "opcode"], values.get("mode", "reduce"), on_change=self._on_pickle_mode)
            self._label("协议版本")
            self._add_combo("protocol", [str(i) for i in range(6)], values.get("protocol", "0"))
            if values.get("mode", "reduce") == "reduce":
                self._label("可调用模块"); self._add_entry("callable_module", values.get("callable_module", ""))
                self._label("可调用名称"); self._add_entry("callable_name", values.get("callable_name", ""))
                self._label("参数列表（JSON 数组）"); self._add_textbox("args", values.get("args", "[]"))
                self._label("可选 state（JSON；留空表示不生成 BUILD）"); self._add_textbox("state", values.get("state", ""), 70)
            else:
                self._label("Opcode 源码（每行一个：NAME [参数]）")
                self._add_textbox("opcode_source", values.get("opcode_source", ""), 130)
        elif fmt == "dotnet":
            self._label("BinaryFormatter 基础载荷（Base64）")
            self._add_textbox("base_payload_base64", values.get("base_payload_base64", ""), 110)
            self._label("字符串替换映射（JSON 对象）")
            self._add_textbox("replacements", values.get("replacements", "{}"))
        elif fmt == "yaml":
            self._label("Python 模块（module）"); self._add_entry("module", values.get("module", ""))
            self._label("PyYAML 标签类型")
            self._add_combo("yaml_kind", ["object", "apply", "new", "name"], values.get("yaml_kind", "object"))
            self._label("调用参数序列（JSON 数组；apply 模式）"); self._add_textbox("args", values.get("args", "[]"))
        self.editor_layout.addWidget(make_button("应用修改", self._apply_block, primary=True))
        row = QHBoxLayout()
        row.addWidget(make_button("添加属性", self._on_add_property))
        row.addWidget(make_button("复制块", self._on_duplicate_block))
        row.addWidget(make_button("删除块", self._on_delete_block, danger=True))
        self.editor_layout.addLayout(row)

    def _on_pickle_mode(self, _value: str) -> None:
        if self._syncing:
            return
        self._render_editor()

    def _build_property_form(self, values: dict) -> None:
        fmt = values.get("fmt", self.controller.current_format)
        self._label("属性名"); self._add_entry("prop_name", values["name"])
        self._label("值类型")
        choices = kind_choices()
        labels = [label for _vt, label in choices]
        current = next((label for vt, label in choices if vt == values["vt"]), labels[0])
        self._syncing = True
        self._add_combo("prop_kind", labels, current, on_change=self._on_prop_kind)
        self._syncing = False
        self._label("属性值")
        vt = values["vt"]
        if vt == "null":
            self._label("null — 无需填写")
        elif vt == "bool":
            self._add_combo("prop_value", ["true", "false"], values["value_text"])
        elif vt == "object_ref":
            refs = values.get("ref_options") or [""]
            current_ref = values["value_text"]
            combo_vals = list(refs)
            if current_ref and current_ref not in combo_vals:
                combo_vals.append(current_ref)
            self._add_combo("prop_value", combo_vals, current_ref if current_ref in combo_vals else combo_vals[0])
        elif vt in ("string", "bytes", "array", "map"):
            self._add_textbox("prop_value", values["value_text"], 46 if vt == "string" else 90)
        else:
            self._add_entry("prop_value", values["value_text"])
        if fmt == "php":
            self._label("可见性"); self._add_combo("php_visibility", ["public", "protected", "private"], values["php_visibility"])
            self._label("属主类（owner_class）"); self._add_entry("owner_class", values["owner_class"])
            self._label("引用类型（object_ref 时）"); self._add_combo("php_ref_type", ["R", "r"], values["php_ref_type"])
        elif fmt == "java":
            self._label("Java 类型代码"); self._add_combo("java_type", ["B", "C", "D", "F", "I", "J", "S", "Z", "L", "["], values["java_type"])
            self._label("Java 签名（L / [ 时）"); self._add_entry("java_signature", values["java_signature"])
        self.editor_layout.addWidget(make_button("应用修改", self._apply_property, primary=True))
        sel = self.controller.selection
        block_id = sel[1] if sel and len(sel) > 1 else ""
        index = sel[2] if sel and len(sel) > 2 else -1
        self.editor_layout.addWidget(make_button("删除属性", lambda: self._on_delete_property(block_id, index), danger=True))

    def _editor_text(self, key: str, default: str = "") -> str:
        widget = self._editor_widgets.get(key)
        if widget is None:
            return default
        if isinstance(widget, QPlainTextEdit):
            return widget.toPlainText()
        if isinstance(widget, QComboBox):
            return widget.currentText()
        if isinstance(widget, QCheckBox):
            return "true" if widget.isChecked() else "false"
        if isinstance(widget, QLineEdit):
            return widget.text()
        return default

    def _apply_block(self) -> None:
        ctrl = self.controller
        block = ctrl.selected_block()
        if block is None:
            return
        values = ctrl.block_form_values()
        fmt = values.get("fmt", ctrl.current_format)
        fields: dict = {}
        if fmt == "php":
            fields["serializable"] = self._editor_text("serializable", "false") == "true"
            fields["serialized_output"] = self._editor_text("serialized_output", "{SERIALIZE_OUTPUT}")
        elif fmt == "java":
            fields["uid"] = self._editor_text("uid", "")
            fields["super_class"] = self._editor_text("super_class", "")
        elif fmt == "pickle":
            fields["mode"] = self._editor_text("mode", "reduce")
            fields["protocol"] = self._editor_text("protocol", "0")
            fields["callable_module"] = self._editor_text("callable_module", "")
            fields["callable_name"] = self._editor_text("callable_name", "")
            fields["args"] = self._editor_text("args", "[]")
            fields["state"] = self._editor_text("state", "")
            fields["opcode_source"] = self._editor_text("opcode_source", "")
        elif fmt == "dotnet":
            fields["base_payload_base64"] = self._editor_text("base_payload_base64", "")
            fields["replacements"] = self._editor_text("replacements", "{}")
        elif fmt == "yaml":
            fields["module"] = self._editor_text("module", "")
            fields["yaml_kind"] = self._editor_text("yaml_kind", "object")
            fields["args"] = self._editor_text("args", "[]")
        ok = ctrl.update_block(
            new_id=self._editor_text("id", block.id),
            class_name=self._editor_text("class_name", block.class_name), **fields,
        )
        if ok:
            self.editor_error.setText(""); self._refresh_all()
        else:
            self.editor_error.setText(ctrl.feedback); self._refresh_status()

    def _apply_property(self, *, kind_changed: bool = False) -> None:
        ctrl = self.controller
        values = ctrl.property_form_values()
        if not values:
            return
        choices = kind_choices()
        label_to_vt = {label: vt for vt, label in choices}
        vt = label_to_vt.get(self._editor_text("prop_kind", values["vt"]), values["vt"])
        value_text = self._editor_text("prop_value", values["value_text"])
        if vt == "object_ref":
            for block in ctrl.graph.blocks:
                if value_text == f"{block.id} · {block.class_name}":
                    value_text = block.id; break
        ok = ctrl.update_property(
            name=self._editor_text("prop_name", values["name"]), vt=vt, value_text=value_text,
            php_visibility=self._editor_text("php_visibility", values["php_visibility"]),
            owner_class=self._editor_text("owner_class", values["owner_class"]),
            php_ref_type=self._editor_text("php_ref_type", values["php_ref_type"]),
            java_type=self._editor_text("java_type", values["java_type"]),
            java_signature=self._editor_text("java_signature", values["java_signature"]),
            kind_changed=kind_changed,
        )
        if ok:
            self.editor_error.setText(""); self._refresh_all()
        else:
            self.editor_error.setText(ctrl.feedback); self._refresh_status()

    def _on_prop_kind(self, _label: str) -> None:
        if self._syncing:
            return
        ctrl = self.controller
        values = ctrl.property_form_values()
        if not values:
            return
        choices = kind_choices()
        label_to_vt = {label: vt for vt, label in choices}
        vt = label_to_vt.get(self._editor_text("prop_kind", values["vt"]), values["vt"])
        if vt == values["vt"]:
            return
        ok = ctrl.update_property(
            name=self._editor_text("prop_name", values["name"]), vt=vt, value_text="",
            php_visibility=self._editor_text("php_visibility", values["php_visibility"]),
            owner_class=self._editor_text("owner_class", values["owner_class"]),
            php_ref_type=self._editor_text("php_ref_type", values["php_ref_type"]),
            java_type=self._editor_text("java_type", values["java_type"]),
            java_signature=self._editor_text("java_signature", values["java_signature"]),
            kind_changed=True,
        )
        if ok:
            self.editor_error.setText(""); self._refresh_all()
        else:
            self.editor_error.setText(ctrl.feedback); self._refresh_status()

    # --------------------------------------------------------------- render
    def _refresh_status(self) -> None:
        ctrl = self.controller
        result = ctrl.result
        color = TEXT
        if result is not None:
            color = OK if result.valid else ERR
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")
        self.status_label.setText(ctrl.status_text())

    def _render_templates(self) -> None:
        ctrl = self.controller
        for fmt, widget in self.template_lists.items():
            widget.clear()
            for tpl in ctrl.templates_for(fmt):
                item = QListWidgetItem(f"{tpl.name}\n{tpl.meta_text}\n⤷ {tpl.trigger_text}")
                item.setData(0x0100, tpl)
                item.setToolTip(tpl.description)
                widget.addItem(item)
        if FORMAT_ORDER.index(ctrl.current_format) != self.template_tabs.currentIndex():
            self._syncing = True
            self.template_tabs.setCurrentIndex(FORMAT_ORDER.index(ctrl.current_format))
            self._syncing = False

    def _render_graph(self) -> None:
        ctrl = self.controller
        labels, mapping = ctrl.root_options()
        self._syncing = True
        self.root_combo.clear()
        for label, value in mapping.items():
            self.root_combo.addItem(label, value)
        current = next((label for label, value in mapping.items() if value == ctrl.graph.root_id), "（无）")
        idx = self.root_combo.findText(current)
        if idx >= 0: self.root_combo.setCurrentIndex(idx)
        self._syncing = False
        self.graph_list.clear()
        for key, label in ctrl.graph_rows():
            item = QListWidgetItem(label)
            item.setData(0x0100, key)
            self.graph_list.addItem(item)
            selected = False
            if ctrl.selection:
                if key[0] == "block" and ctrl.selection == ("block", key[1]):
                    selected = True
                elif key[0] == "property" and ctrl.selection == ("property", key[1], key[2]):
                    selected = True
            if selected:
                self.graph_list.setCurrentItem(item)

    def _render_output(self) -> None:
        ctrl = self.controller
        result = ctrl.result
        ok = result is not None and result.valid
        self.output_status.setText(ctrl.output_status_text())
        self.output_status.setStyleSheet(f"color: {OK if ok else (ERR if result is not None else MUTED)};")
        views = ctrl.output_views()
        for key, box in self.output_boxes.items():
            box.setPlainText(views.get(key, ""))
        warnings = ctrl.warnings_text()
        self.warning_label.setText(warnings)
        self.warning_label.setStyleSheet(f"color: {ERR if result is not None and not result.valid else WARN};")
        self.hint_magic_box.setPlainText(ctrl.magic_text)
        self.hint_filters_box.setPlainText(ctrl.filters_text)
        self._syncing = True
        mapping = {"text": 0, "hex": 1, "b64": 2}
        self.output_tabs.setCurrentIndex(mapping.get(ctrl.output_tab, 0))
        self._syncing = False

    def _refresh_all(self) -> None:
        self._render_templates()
        self._render_graph()
        self._render_editor()
        self._render_output()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


DeserTuiApp = DeserGuiApp
