"""Qt 6 (PySide6) desktop GUI for upload-tui."""

from __future__ import annotations

from .qt_support import Qt

from typing import Any

from ..core.controller import WorkbenchController
from ..core.registry import Registry
from ..htaccess import HtaccessSpec
from ..webshell.spec import WebshellSpec
from .dialogs import ExportDialog
from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit, QScrollArea,
    QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout, ensure_qapp,
    fit_window, make_button,
)


class UploadGuiApp(QMainWindow):
    def __init__(self, registry: Registry | None = None, *, initial_parser: str = "php",
                 initial_language: str = "php", initial_context: str = "multipart") -> None:
        self._qapp = ensure_qapp("upload-tui")
        super().__init__()
        self.registry = registry or Registry()
        self.controller = WorkbenchController(
            self.registry, initial_parser=initial_parser,
            initial_language=initial_language, initial_context=initial_context,
        )
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._field_after = None
        self._tech_checks: dict[str, dict[str, QCheckBox]] = {}
        self._filter_checks: dict[str, QCheckBox] = {}
        self._webshell_obf_checks: dict[str, QCheckBox] = {}
        self._webshell_live = False
        self._htaccess_live = False
        self._webshell_result = None
        self._htaccess_result = None
        self.setWindowTitle("upload-tui — 上传载荷骨架变形器")
        fit_window(self, 1500, 900)
        self._build_ui()
        self._bind_shortcuts()
        self._init_state()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        top = QFrame(); top.setObjectName("panel")
        tl = QHBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6)
        brand = QLabel("upload-tui"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        tl.addWidget(brand)
        tl.addWidget(QLabel("搜索 Ctrl+F"), 0)
        self.search_edit = QLineEdit(); self.search_edit.setPlaceholderText("搜索技术 / 模板 / 假设 / 策略 / 解析差异")
        self.search_edit.textChanged.connect(self._on_search)
        tl.addWidget(self.search_edit, 1)
        tl.addWidget(make_button("复制预览 Ctrl+Shift+C", self.copy_preview))
        tl.addWidget(make_button("导出预览", lambda: self.open_export_dialog("preview")))
        tl.addWidget(make_button("退出 Ctrl+Q", self.close))
        outer.addWidget(top)
        self.search_panel = QListWidget(); self.search_panel.setMaximumHeight(140)
        self.search_panel.itemClicked.connect(self._on_search_result)
        self.search_panel.hide()
        outer.addWidget(self.search_panel)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(320)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        sel_row = QHBoxLayout()
        self.parser_combo = QComboBox(); self.language_combo = QComboBox(); self.context_combo = QComboBox()
        for combo, options, value in (
            (self.parser_combo, self.registry.parser_options(), self.controller.target_parser),
            (self.language_combo, self.registry.webshell.language_options(), self.controller.target_language),
            (self.context_combo, self.registry.contexts(), self.controller.target_context),
        ):
            for label, val in options:
                combo.addItem(label, val)
            idx = combo.findData(value)
            if idx >= 0: combo.setCurrentIndex(idx)
        self.parser_combo.currentIndexChanged.connect(lambda _i: self.on_parser_changed(self.parser_combo.currentData()))
        self.language_combo.currentIndexChanged.connect(lambda _i: self.on_language_changed(self.language_combo.currentData()))
        self.context_combo.currentIndexChanged.connect(lambda _i: self.on_context_changed(self.context_combo.currentData()))
        for combo in (self.parser_combo, self.language_combo, self.context_combo):
            ll.addWidget(combo)
        self.left_tabs = QTabWidget()

        tech_tab = QWidget(); ttl = QVBoxLayout(tech_tab); ttl.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        container = QWidget(); cl = QVBoxLayout(container); cl.setAlignment(Qt.AlignmentFlag.AlignTop); cl.setSpacing(2)
        for category, label, transforms in self.registry.grouped_transforms():
            header = QLabel(f"{label} · {len(transforms)} 项"); header.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
            cl.addWidget(header)
            self._tech_checks[category] = {}
            for transform in transforms:
                check = QCheckBox(transform.name); check.setToolTip(transform.description)
                check.toggled.connect(lambda checked, tid=transform.id: self.on_transform_toggled(tid, checked))
                cl.addWidget(check)
                self._tech_checks[category][transform.id] = check
        scroll.setWidget(container); ttl.addWidget(scroll)
        self.left_tabs.addTab(tech_tab, "绕过技术")

        tpl_tab = QWidget(); tpll = QVBoxLayout(tpl_tab); tpll.setContentsMargins(4, 4, 4, 4)
        self.template_list = QListWidget(); self.template_list.itemClicked.connect(self._on_template_clicked)
        tpll.addWidget(self.template_list, 1)
        self.left_tabs.addTab(tpl_tab, "模板")
        self.left_tabs.currentChanged.connect(self._on_left_tab)

        strat_tab = QWidget(); stl = QVBoxLayout(strat_tab); stl.setContentsMargins(4, 4, 4, 4)
        self.strategy_list = QListWidget()
        for strategy in self.registry.strategies_in_order():
            item = QListWidgetItem(self.controller.strategy_label(strategy))
            item.setData(0x0100, strategy.id); item.setToolTip(self.controller.strategy_detail(strategy))
            self.strategy_list.addItem(item)
        self.strategy_list.itemClicked.connect(lambda item: self.apply_strategy(item.data(0x0100)))
        stl.addWidget(self.strategy_list, 1)
        self.left_tabs.addTab(strat_tab, "策略")

        notes_tab = QWidget(); ntl = QVBoxLayout(notes_tab); ntl.setContentsMargins(4, 4, 4, 4)
        self.parser_notes_box = QPlainTextEdit(); self.parser_notes_box.setReadOnly(True)
        ntl.addWidget(self.parser_notes_box)
        self.left_tabs.addTab(notes_tab, "解析差异")

        gen_tab = QWidget(); gtl = QVBoxLayout(gen_tab); gtl.setContentsMargins(4, 4, 4, 4)
        self.generator_tabs = QTabWidget()
        self.generator_tabs.addTab(self._build_webshell_tab(), "马骨架")
        self.generator_tabs.addTab(self._build_htaccess_tab(), ".htaccess")
        gtl.addWidget(self.generator_tabs)
        self.left_tabs.addTab(gen_tab, "生成器")
        ll.addWidget(self.left_tabs, 1)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cnl = QVBoxLayout(center); cnl.setContentsMargins(6, 6, 6, 6); cnl.setSpacing(4)
        fields = QHBoxLayout()
        self.filename_edit = QLineEdit("shell.php"); fields.addWidget(QLabel("文件名")); fields.addWidget(self.filename_edit, 1)
        self.content_type_edit = QLineEdit("application/octet-stream"); fields.addWidget(QLabel("Content-Type")); fields.addWidget(self.content_type_edit, 1)
        self.magic_edit = QLineEdit(); self.magic_edit.setPlaceholderText("魔术字节如 \\x47\\x49\\x46"); fields.addWidget(QLabel("魔术字节")); fields.addWidget(self.magic_edit, 1)
        for edit in (self.filename_edit, self.content_type_edit, self.magic_edit):
            edit.textChanged.connect(self._on_form_changed)
        cnl.addLayout(fields)
        cnl.addWidget(QLabel("载荷内容骨架（Tab/Shift+Tab 在占位符间跳转）"))
        self.content_box = QPlainTextEdit(); self.content_box.setMaximumHeight(140)
        self.content_box.textChanged.connect(self._on_content_changed)
        cnl.addWidget(self.content_box)
        self.completion_list = QListWidget(); self.completion_list.setMaximumHeight(90)
        self.completion_list.itemClicked.connect(self._on_completion_clicked)
        self.completion_list.hide(); cnl.addWidget(self.completion_list)
        self.chain_label = QLabel("已应用技术链（点击 × 移除）"); self.chain_label.setStyleSheet(f"color: {MUTED};")
        self.chain_widget = QWidget(); self.chain_layout = QHBoxLayout(self.chain_widget)
        self.chain_layout.setContentsMargins(0, 0, 0, 0); self.chain_widget.setMaximumHeight(50)
        cnl.addWidget(self.chain_label); cnl.addWidget(self.chain_widget)
        cnl.addWidget(QLabel("变体预览（只读）"))
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        cnl.addWidget(self.preview_box, 1)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(320)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        filter_tab = QWidget(); fl = QVBoxLayout(filter_tab); fl.setContentsMargins(4, 4, 4, 4)
        fscroll = QScrollArea(); fscroll.setWidgetResizable(True)
        fw = QWidget(); fcl = QVBoxLayout(fw); fcl.setAlignment(Qt.AlignmentFlag.AlignTop)
        for assumption in self.registry.assumptions_in_order():
            check = QCheckBox(assumption.name); check.setToolTip(assumption.description)
            check.toggled.connect(lambda checked, aid=assumption.id: self.on_assumption_changed(aid, checked))
            fcl.addWidget(check); self._filter_checks[assumption.id] = check
        fscroll.setWidget(fw); fl.addWidget(fscroll)
        self.right_tabs.addTab(filter_tab, "过滤器假设")

        rec_tab = QWidget(); recl = QVBoxLayout(rec_tab); recl.setContentsMargins(4, 4, 4, 4)
        self.rec_summary = QLabel(""); self.rec_summary.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        recl.addWidget(self.rec_summary)
        self.rec_scroll = QScrollArea(); self.rec_scroll.setWidgetResizable(True)
        self.rec_widget = QWidget(); self.rec_layout = QVBoxLayout(self.rec_widget); self.rec_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.rec_scroll.setWidget(self.rec_widget); recl.addWidget(self.rec_scroll, 1)
        self.right_tabs.addTab(rec_tab, "推荐技术")

        ref_tab = QWidget(); refl = QVBoxLayout(ref_tab); refl.setContentsMargins(4, 4, 4, 4)
        self.ref_switch = QComboBox(); self.ref_switch.addItems(["解析差异", "技术速查"])
        self.ref_switch.currentIndexChanged.connect(self._on_ref_switch)
        refl.addWidget(self.ref_switch)
        self.ref_box = QPlainTextEdit(); self.ref_box.setReadOnly(True)
        refl.addWidget(self.ref_box, 1)
        self.right_tabs.addTab(ref_tab, "速查")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([350, 680, 470])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _build_webshell_tab(self) -> QWidget:
        w = QWidget(); layout = QVBoxLayout(w); layout.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        inner = QWidget(); form = QVBoxLayout(inner); form.setAlignment(Qt.AlignmentFlag.AlignTop); form.setSpacing(3)
        self.ws_language_combo = QComboBox()
        for label, val in self.registry.webshell.language_options():
            self.ws_language_combo.addItem(label, val)
        self.ws_language_combo.currentIndexChanged.connect(lambda _i: self._refresh_webshell(language_changed=True))
        form.addWidget(QLabel("语言")); form.addWidget(self.ws_language_combo)
        self.ws_param_edit = QLineEdit("cmd"); self.ws_param_edit.textChanged.connect(lambda _t: self._refresh_webshell())
        form.addWidget(QLabel("参数名")); form.addWidget(self.ws_param_edit)
        self.ws_source_combo = QComboBox(); self.ws_source_combo.currentIndexChanged.connect(lambda _i: self._refresh_webshell())
        form.addWidget(QLabel("接收方式")); form.addWidget(self.ws_source_combo)
        self.ws_var_edit = QLineEdit("x"); self.ws_var_edit.textChanged.connect(lambda _t: self._refresh_webshell())
        form.addWidget(QLabel("变量名（PHP）")); form.addWidget(self.ws_var_edit)
        self.ws_func_edit = QLineEdit("system"); self.ws_func_edit.textChanged.connect(lambda _t: self._refresh_webshell())
        form.addWidget(QLabel("函数名（PHP）")); form.addWidget(self.ws_func_edit)
        self.ws_param_enc_combo = QComboBox(); self.ws_param_enc_combo.currentIndexChanged.connect(lambda _i: self._refresh_webshell())
        form.addWidget(QLabel("参数编码")); form.addWidget(self.ws_param_enc_combo)
        self.ws_out_enc_combo = QComboBox(); self.ws_out_enc_combo.currentIndexChanged.connect(lambda _i: self._refresh_webshell())
        form.addWidget(QLabel("输出编码")); form.addWidget(self.ws_out_enc_combo)
        form.addWidget(QLabel("混淆选项"))
        for item, supported in self.registry.webshell.obfuscation_options("php"):
            check = QCheckBox(item.get("label", item.get("id", ""))); check.setEnabled(bool(supported))
            check.toggled.connect(lambda _c: self._refresh_webshell())
            form.addWidget(check); self._webshell_obf_checks[item["id"]] = check
        self.ws_image_check = QCheckBox("输出图片马字符串骨架"); self.ws_image_check.toggled.connect(lambda _c: self._refresh_webshell())
        form.addWidget(self.ws_image_check)
        self.ws_preview = QPlainTextEdit(); self.ws_preview.setReadOnly(True); self.ws_preview.setMaximumHeight(110)
        form.addWidget(QLabel("马骨架预览（只读）")); form.addWidget(self.ws_preview)
        self.ws_risk = QLabel(""); self.ws_risk.setWordWrap(True); self.ws_risk.setStyleSheet(f"color: {WARN};")
        form.addWidget(self.ws_risk)
        self.ws_link_check = QCheckBox("实时联动到内容模板（互斥）"); self.ws_link_check.toggled.connect(self._on_ws_link)
        form.addWidget(self.ws_link_check)
        row = QHBoxLayout()
        row.addWidget(make_button("复制", self._ws_copy)); row.addWidget(make_button("应用为内容模板", self._ws_apply))
        row.addWidget(make_button("导出", self._ws_export))
        rw = QWidget(); rw.setLayout(row); form.addWidget(rw)
        scroll.setWidget(inner); layout.addWidget(scroll)
        return w

    def _build_htaccess_tab(self) -> QWidget:
        w = QWidget(); layout = QVBoxLayout(w); layout.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        inner = QWidget(); form = QVBoxLayout(inner); form.setAlignment(Qt.AlignmentFlag.AlignTop); form.setSpacing(3)
        self.ht_ext_edit = QLineEdit(".jpg"); self.ht_ext_edit.textChanged.connect(lambda _t: self._refresh_htaccess())
        form.addWidget(QLabel("扩展名")); form.addWidget(self.ht_ext_edit)
        self.ht_handler_edit = QLineEdit("application/x-httpd-php"); self.ht_handler_edit.textChanged.connect(lambda _t: self._refresh_htaccess())
        form.addWidget(QLabel("处理器")); form.addWidget(self.ht_handler_edit)
        self.ht_add_type = QCheckBox("AddType"); self.ht_add_type.setChecked(True); self.ht_add_type.toggled.connect(lambda _c: self._refresh_htaccess())
        form.addWidget(self.ht_add_type)
        self.ht_add_handler = QCheckBox("AddHandler"); self.ht_add_handler.toggled.connect(lambda _c: self._refresh_htaccess()); form.addWidget(self.ht_add_handler)
        self.ht_set_handler = QCheckBox("SetHandler"); self.ht_set_handler.toggled.connect(lambda _c: self._refresh_htaccess()); form.addWidget(self.ht_set_handler)
        self.ht_ifmodule = QCheckBox("IfModule 包裹"); self.ht_ifmodule.toggled.connect(lambda _c: self._refresh_htaccess()); form.addWidget(self.ht_ifmodule)
        self.ht_header = QCheckBox("文件头注释"); self.ht_header.setChecked(True); self.ht_header.toggled.connect(lambda _c: self._refresh_htaccess()); form.addWidget(self.ht_header)
        self.ht_auto = QCheckBox("auto_prepend_file"); self.ht_auto.toggled.connect(lambda _c: self._refresh_htaccess()); form.addWidget(self.ht_auto)
        self.ht_target_edit = QLineEdit("{TARGET_PATH}"); self.ht_target_edit.textChanged.connect(lambda _t: self._refresh_htaccess())
        form.addWidget(QLabel("目标路径占位")); form.addWidget(self.ht_target_edit)
        self.ht_preview = QPlainTextEdit(); self.ht_preview.setReadOnly(True); self.ht_preview.setMaximumHeight(130)
        form.addWidget(QLabel(".htaccess 预览（只读）")); form.addWidget(self.ht_preview)
        self.ht_link_check = QCheckBox("实时联动到内容模板（互斥）"); self.ht_link_check.toggled.connect(self._on_ht_link)
        form.addWidget(self.ht_link_check)
        row = QHBoxLayout()
        row.addWidget(make_button("复制", self._ht_copy)); row.addWidget(make_button("应用为内容模板", self._ht_apply))
        row.addWidget(make_button("导出", self._ht_export))
        rw = QWidget(); rw.setLayout(row); form.addWidget(rw)
        scroll.setWidget(inner); layout.addWidget(scroll)
        return w

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+F", self._focus_search),
            ("Ctrl+Shift+C", self.copy_preview),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    def _focus_search(self) -> None:
        self.search_edit.setFocus(); self.search_edit.selectAll()

    # ------------------------------------------------------------- state
    def _init_state(self) -> None:
        self._refresh_webshell()
        self._refresh_htaccess()
        self._recompute()
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {OK};")
        self.status_label.setText(self.controller.initial_ready_message() if hasattr(self.controller, "initial_ready_message") else "就绪")

    def _base_payload(self):
        return self.controller.build_base_payload(
            filename=self.filename_edit.text(), content_type=self.content_type_edit.text(),
            magic_text=self.magic_edit.text(), content=self.content_box.toPlainText(),
        )

    def _recompute(self) -> None:
        ctrl = self.controller
        inputs = ctrl.make_refresh_inputs(self._base_payload())
        ctrl.apply_refresh_outputs(ctrl.compute_refresh(inputs))
        self.preview_box.setPlainText(ctrl.preview_text)
        self._render_chain()
        view = ctrl.recommendation_view()
        self.rec_summary.setText(view.summary)
        clear_layout(self.rec_layout)
        for item in view.visible_items:
            box = QFrame(); box.setObjectName("panel")
            bl = QVBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
            label = QLabel(ctrl.recommendation_button_label(item)); label.setWordWrap(True)
            bl.addWidget(label)
            bl.addWidget(make_button("一键应用", lambda _c=False, tid=item.transform.id: self.apply_recommendation(tid)))
            self.rec_layout.addWidget(box)
        self._render_snapshot()
        self.ref_switch.currentIndexChanged.disconnect() if False else None
        self.ref_box.setPlainText(ctrl.parser_notes_text() if self.ref_switch.currentIndex() == 0 else ctrl.tech_table_text())

    def _render_snapshot(self) -> None:
        snap = self.controller.status_snapshot(filename_fallback=self.filename_edit.text())
        color = WARN if snap.warnings else TEXT
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")
        text = snap.primary
        if snap.secondary:
            text += "  |  " + snap.secondary
        if snap.feedback:
            text += "  |  " + snap.feedback
        self.status_label.setText(text)

    def _render_chain(self) -> None:
        clear_layout(self.chain_layout)
        ids = self.controller.valid_selected_transform_ids()
        if not ids:
            label = QLabel("（尚未应用技术）"); label.setStyleSheet(f"color: {MUTED};")
            self.chain_layout.addWidget(label); return
        for index, tid in enumerate(ids):
            transform = self.registry.get_transform(tid)
            name = transform.name if transform else tid
            button = make_button(f"{index + 1}. {name} ×", lambda _c=False, i=index: self.remove_chain_step(i))
            self.chain_layout.addWidget(button)

    def _sync_tech_checks(self) -> None:
        selected = set(self.controller.selected_transform_ids)
        self._syncing = True
        try:
            for checks in self._tech_checks.values():
                for tid, check in checks.items():
                    check.setChecked(tid in selected)
        finally:
            self._syncing = False

    def _refresh_template_list(self) -> None:
        self.template_list.clear()
        category_combo = getattr(self, "template_category_combo", None)
        view = self.controller.template_view()
        for template in view.visible:
            item = QListWidgetItem(self.controller.template_label(template) if hasattr(self.controller, "template_label") else f"{template.name} · {template.category}")
            item.setData(0x0100, template.id); item.setToolTip(self.controller.template_detail(template))
            self.template_list.addItem(item)

    # ------------------------------------------------------------ events
    def _on_left_tab(self, index: int) -> None:
        if index == 1:
            self._refresh_template_list()

    def _on_form_changed(self) -> None:
        if not self._syncing:
            self._recompute()

    def _on_content_changed(self) -> None:
        if self._syncing:
            return
        from PySide6.QtCore import QTimer
        if self._field_after is not None:
            self._field_after.stop()
        self._field_after = QTimer(self); self._field_after.setSingleShot(True)
        self._field_after.setInterval(120); self._field_after.timeout.connect(self._recompute)
        self._field_after.start()
        self._update_completion()

    def _update_completion(self) -> None:
        text = self.content_box.toPlainText()
        cursor = self.content_box.textCursor()
        view = self.controller.completion_view(text, cursor.position())
        self.completion_list.clear()
        if view is None or not view.items:
            self.completion_list.hide(); return
        for item in view.items[:8]:
            li = QListWidgetItem(self.controller.completion_label(item))
            li.setData(0x0100, (view.start, view.end, item.insert))
            self.completion_list.addItem(li)
        self.completion_list.show()

    def _on_completion_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(0x0100)
        if not isinstance(data, tuple):
            return
        start, end, insert = data
        text = self.content_box.toPlainText()
        new_text = text[:start] + insert + text[end:]
        self.content_box.blockSignals(True)
        self.content_box.setPlainText(new_text)
        self.content_box.blockSignals(False)
        self.completion_list.hide()
        self._recompute()

    def on_parser_changed(self, value: str | None) -> None:
        if self._syncing or not value: return
        if self.controller.set_parser(value):
            self._recompute()

    def on_language_changed(self, value: str | None) -> None:
        if self._syncing or not value: return
        if self.controller.set_language(value):
            idx = self.ws_language_combo.findData(value)
            if idx >= 0:
                self._syncing = True; self.ws_language_combo.setCurrentIndex(idx); self._syncing = False
            self._refresh_webshell(language_changed=True)
            self._recompute()

    def on_context_changed(self, value: str | None) -> None:
        if self._syncing or not value: return
        if self.controller.set_context(value):
            self._recompute()

    def on_transform_toggled(self, transform_id: str, checked: bool) -> None:
        if self._syncing: return
        self.controller.set_transform_selected(transform_id, checked)
        self._recompute()

    def remove_chain_step(self, index: int) -> None:
        message = self.controller.remove_chain_step(index)
        self._sync_tech_checks()
        self.controller.feedback = message
        self._recompute()

    def on_assumption_changed(self, assumption_id: str, checked: bool) -> None:
        if self._syncing: return
        self.controller.set_assumption_selected(assumption_id, checked)
        self._recompute()

    def apply_strategy(self, strategy_id: str | None) -> None:
        if not strategy_id: return
        message = self.controller.apply_strategy(strategy_id)
        self._sync_tech_checks()
        self.controller.feedback = message
        self._recompute()

    def apply_recommendation(self, transform_id: str) -> None:
        message = self.controller.apply_recommendation(transform_id)
        self._sync_tech_checks()
        self.controller.feedback = message
        self._recompute()

    def _on_template_clicked(self, item: QListWidgetItem) -> None:
        tid = item.data(0x0100)
        if not tid: return
        template = self.registry.get_template(tid)
        if template is None: return
        cursor = self.content_box.textCursor()
        text = self.content_box.toPlainText()
        start, end = cursor.selectionStart(), cursor.selectionEnd()
        new_text = text[:start] + template.template + text[end:]
        self.content_box.blockSignals(True); self.content_box.setPlainText(new_text); self.content_box.blockSignals(False)
        self.controller.feedback = self.controller.template_feedback(template)
        self._recompute()

    def _on_search(self, text: str) -> None:
        self.search_panel.clear()
        query = text.strip()
        if not query:
            self.search_panel.hide(); return
        results = self.controller.search_results(query)
        for result in results:
            item = QListWidgetItem(self.controller.search_result_label(result))
            item.setData(0x0100, result)
            self.search_panel.addItem(item)
        self.search_panel.setVisible(bool(results))

    def _on_search_result(self, item: QListWidgetItem) -> None:
        result = item.data(0x0100)
        if result is None: return
        self.search_edit.blockSignals(True); self.search_edit.clear(); self.search_edit.blockSignals(False)
        self.search_panel.hide()
        if result.kind == "transform":
            self.controller.set_transform_selected(result.id, True)
            self._sync_tech_checks(); self.controller.feedback = f"已应用技术：{result.label}"; self._recompute()
        elif result.kind == "template":
            self.left_tabs.setCurrentIndex(1)
        elif result.kind == "strategy":
            self.apply_strategy(result.id)
        elif result.kind == "assumption":
            self.controller.set_assumption_selected(result.id, True)
            check = self._filter_checks.get(result.id)
            if check is not None:
                self._syncing = True; check.setChecked(True); self._syncing = False
            self._recompute()
        elif result.kind == "parser":
            self.on_parser_changed(result.id)

    def _on_ref_switch(self, index: int) -> None:
        ctrl = self.controller
        if index == 1:
            self.ref_box.setPlainText(ctrl.tech_table_text())
        else:
            self.ref_box.setPlainText(ctrl.parser_notes_text())

    def copy_preview(self) -> None:
        text = self.controller.preview_text
        if not text:
            self.ref_status("当前没有可复制的预览"); return
        self._qapp.clipboard().setText(text)
        self.controller.feedback = f"已复制预览（{len(text)} 字符）"
        self._render_snapshot()

    def ref_status(self, message: str) -> None:
        self.controller.feedback = message
        self._render_snapshot()

    def open_export_dialog(self, default_format: str = "preview") -> None:
        contents = self.controller.export_contents()
        try:
            dialog = ExportDialog(self, contents, default_format=default_format,
                                  on_result=lambda path: self._on_export(path))
            dialog.exec()
        except ValueError as exc:
            self.ref_status(str(exc))

    def _on_export(self, path: str | None) -> None:
        if path:
            self.controller.last_export_path = path
            self.controller.feedback = f"已导出文本文件：{path}"
            self._render_snapshot()

    # webshell -------------------------------------------------------------
    def _refresh_webshell(self, *, language_changed: bool = False) -> None:
        if self._syncing:
            return
        ws = self.registry.webshell
        lang = self.ws_language_combo.currentData() or "php"
        if language_changed:
            info = ws.get_language(lang)
            self._syncing = True
            try:
                self.ws_source_combo.clear()
                for label, val in ws.source_options(lang):
                    self.ws_source_combo.addItem(label, val)
                idx = self.ws_source_combo.findData(info.default_source)
                if idx >= 0: self.ws_source_combo.setCurrentIndex(idx)
                self.ws_param_enc_combo.clear()
                for label, val in ws.param_encoding_options(lang):
                    self.ws_param_enc_combo.addItem(label, val)
                self.ws_out_enc_combo.clear()
                for label, val in ws.output_encoding_options(lang):
                    self.ws_out_enc_combo.addItem(label, val)
                supported = set(info.obfuscations)
                for obf_id, check in self._webshell_obf_checks.items():
                    check.setEnabled(obf_id in supported)
                    if obf_id not in supported:
                        check.setChecked(False)
            finally:
                self._syncing = False
        try:
            spec = WebshellSpec(
                language=lang, param_name=self.ws_param_edit.text(),
                param_source=self.ws_source_combo.currentData() or ws.get_language(lang).default_source,
                param_encoding=self.ws_param_enc_combo.currentData() or "none",
                output_encoding=self.ws_out_enc_combo.currentData() or "none",
                var_name=self.ws_var_edit.text(), func_name=self.ws_func_edit.text(),
                obfuscation=[oid for oid, check in self._webshell_obf_checks.items() if check.isChecked()],
                image_enabled=bool(self.ws_image_check.isChecked()),
            )
            result = ws.generate(spec)
        except Exception as exc:
            self.ws_preview.setPlainText(f"生成失败：{exc}"); return
        self._webshell_result = result
        self.ws_preview.setPlainText(result.skeleton)
        self.ws_risk.setText(result.risk_note)
        if self._webshell_live:
            self._set_content_text(result.skeleton)

    def _set_content_text(self, text: str) -> None:
        self._syncing = True
        self.content_box.setPlainText(text)
        self._syncing = False
        self._recompute()

    def _on_ws_link(self, checked: bool) -> None:
        self._webshell_live = bool(checked)
        self.controller.apply_webshell_link_state(self._webshell_live)
        if checked:
            self._htaccess_live = True
            self.ht_link_check.blockSignals(True); self.ht_link_check.setChecked(False); self.ht_link_check.blockSignals(False)
            if self._webshell_result is not None:
                self._set_content_text(self._webshell_result.skeleton)
        self._render_snapshot()

    def _ws_copy(self) -> None:
        if self._webshell_result is None: return
        self._qapp.clipboard().setText(self._webshell_result.skeleton)
        self.controller.feedback = f"已复制马骨架 {len(self._webshell_result.skeleton)} 字符"
        self._render_snapshot()

    def _ws_apply(self) -> None:
        if self._webshell_result is None: return
        self._set_content_text(self._webshell_result.skeleton)
        self.controller.feedback = "已将马骨架写入内容模板（未自动应用技术链）"
        self._render_snapshot()

    def _ws_export(self) -> None:
        if self._webshell_result is None: return
        self.controller.webshell_result = self._webshell_result
        self.open_export_dialog("webshell")

    # htaccess -------------------------------------------------------------
    def _refresh_htaccess(self) -> None:
        if self._syncing:
            return
        try:
            spec = HtaccessSpec(
                extension=self.ht_ext_edit.text(), handler=self.ht_handler_edit.text(),
                add_type=bool(self.ht_add_type.isChecked()), add_handler=bool(self.ht_add_handler.isChecked()),
                set_handler=bool(self.ht_set_handler.isChecked()), auto_prepend=bool(self.ht_auto.isChecked()),
                target_path=self.ht_target_edit.text(), use_ifmodule=bool(self.ht_ifmodule.isChecked()),
                header_comment=bool(self.ht_header.isChecked()),
            )
            result = self.registry.htaccess.generate(spec)
        except Exception as exc:
            self.ht_preview.setPlainText(f"生成失败：{exc}"); return
        self._htaccess_result = result
        self.ht_preview.setPlainText(result.content)
        if self._htaccess_live:
            self._set_content_text(result.content)

    def _on_ht_link(self, checked: bool) -> None:
        self._htaccess_live = bool(checked)
        self.controller.apply_htaccess_link_state(self._htaccess_live)
        if checked:
            self._webshell_live = False
            self.ws_link_check.blockSignals(True); self.ws_link_check.setChecked(False); self.ws_link_check.blockSignals(False)
            if self._htaccess_result is not None:
                self._set_content_text(self._htaccess_result.content)
        self._render_snapshot()

    def _ht_copy(self) -> None:
        if self._htaccess_result is None: return
        self._qapp.clipboard().setText(self._htaccess_result.content)
        self.controller.feedback = f"已复制 .htaccess 文本 {len(self._htaccess_result.content)} 字符"
        self._render_snapshot()

    def _ht_apply(self) -> None:
        if self._htaccess_result is None: return
        self._set_content_text(self._htaccess_result.content)
        self.controller.feedback = "已将 .htaccess 写入内容模板（未自动应用技术链）"
        self._render_snapshot()

    def _ht_export(self) -> None:
        if self._htaccess_result is None: return
        self.controller.htaccess_result = self._htaccess_result
        self.open_export_dialog("htaccess")

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


UploadTuiApp = UploadGuiApp
