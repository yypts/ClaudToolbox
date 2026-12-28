"""Qt 6 (PySide6) desktop GUI for ssti-tui."""

from __future__ import annotations

from .qt_support import Qt

from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit, QScrollArea,
    QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout, ensure_qapp,
    fit_window, make_button,
)
from .controller import SstiController


class SstiGuiApp(QMainWindow):
    def __init__(
        self,
        *,
        registry=None,
        initial_engine: str = "jinja2",
        initial_context: str = "raw",
        project_dir: str | None = None,
        user_dir: str | None = None,
    ) -> None:
        self._qapp = ensure_qapp("ssti-tui")
        super().__init__()
        self.controller = SstiController(
            registry=registry,
            initial_engine=initial_engine, initial_context=initial_context,
            project_dir=project_dir, user_dir=user_dir,
        )
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._preview_timer = None
        self._assumption_checks: dict[str, QCheckBox] = {}
        self.setWindowTitle("ssti-tui")
        fit_window(self, 1560, 960)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_all()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        top = QFrame(); top.setObjectName("panel")
        tl = QHBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6)
        brand = QLabel("ssti-tui"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        tl.addWidget(brand)
        tl.addWidget(QLabel("引擎"))
        self.engine_combo = QComboBox()
        for label, value in self.controller.engine_options():
            self.engine_combo.addItem(label, value)
        self.engine_combo.currentIndexChanged.connect(self._on_engine)
        tl.addWidget(self.engine_combo)
        tl.addWidget(QLabel("上下文"))
        self.context_combo = QComboBox()
        for label, value in self.controller.context_options():
            self.context_combo.addItem(label, value)
        self.context_combo.currentIndexChanged.connect(self._on_context)
        tl.addWidget(self.context_combo)
        self.param_check = QCheckBox("参数模式"); self.param_check.toggled.connect(self._on_param_mode)
        tl.addWidget(self.param_check)
        self.param_edit = QLineEdit("name"); self.param_edit.setMaximumWidth(110)
        self.param_edit.textChanged.connect(self._on_param_name)
        tl.addWidget(self.param_edit)
        tl.addStretch(1)
        tl.addWidget(make_button("复制变体 Ctrl+Shift+C", self.copy_variant, primary=True))
        tl.addWidget(make_button("退出 Ctrl+Q", self.close))
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(330)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        self.left_tabs = QTabWidget()
        self.tech_list = QListWidget(); self.tech_list.itemClicked.connect(self._on_tech_clicked)
        self.left_tabs.addTab(self._wrap_scroll(self.tech_list), "技术")
        self.template_list = QListWidget(); self.template_list.itemClicked.connect(self._on_template_clicked)
        self.left_tabs.addTab(self._wrap_scroll(self.template_list), "模板")
        chain_tab = QWidget(); ctl = QVBoxLayout(chain_tab); ctl.setContentsMargins(4, 4, 4, 4)
        self.chain_search = QLineEdit(); self.chain_search.setPlaceholderText("过滤链…")
        self.chain_search.textChanged.connect(self._on_chain_search)
        ctl.addWidget(self.chain_search)
        self.chain_list = QListWidget(); self.chain_list.itemClicked.connect(self._on_chain_clicked)
        ctl.addWidget(self.chain_list, 1)
        self.chain_detail = QPlainTextEdit(); self.chain_detail.setReadOnly(True); self.chain_detail.setMaximumHeight(140)
        ctl.addWidget(self.chain_detail)
        self.left_tabs.addTab(chain_tab, "链")
        self.strategy_list = QListWidget(); self.strategy_list.itemClicked.connect(self._on_strategy_clicked)
        self.left_tabs.addTab(self._wrap_scroll(self.strategy_list), "策略")
        ll.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6); cl.setSpacing(4)
        cl.addWidget(QLabel("输入表达式（实时预览）"))
        self.input_box = QPlainTextEdit(); self.input_box.setMaximumHeight(120)
        self.input_box.textChanged.connect(self._on_input_changed)
        cl.addWidget(self.input_box)
        self.warning_label = QLabel(""); self.warning_label.setWordWrap(True); self.warning_label.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.warning_label)
        self.fingerprint_label = QLabel(""); self.fingerprint_label.setWordWrap(True); self.fingerprint_label.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.fingerprint_label)
        self.chain_label = QLabel("已应用技术链"); self.chain_label.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.chain_label)
        self.chain_scroll = QScrollArea(); self.chain_scroll.setWidgetResizable(True); self.chain_scroll.setMaximumHeight(56)
        self.chain_widget = QWidget(); self.chain_layout = QHBoxLayout(self.chain_widget)
        self.chain_layout.setContentsMargins(0, 0, 0, 0); self.chain_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.chain_scroll.setWidget(self.chain_widget); cl.addWidget(self.chain_scroll)
        cl.addWidget(QLabel("变体预览（只读）"))
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        cl.addWidget(self.preview_box, 1)
        self.engine_summary = QPlainTextEdit(); self.engine_summary.setReadOnly(True); self.engine_summary.setMaximumHeight(120)
        cl.addWidget(self.engine_summary)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(360)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        assump_tab = QWidget(); atl = QVBoxLayout(assump_tab); atl.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        aw = QWidget(); acl = QVBoxLayout(aw); acl.setAlignment(Qt.AlignmentFlag.AlignTop); acl.setSpacing(2)
        for category, assumptions in self.controller.assumption_groups():
            head = QLabel(category); head.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); acl.addWidget(head)
            for assumption in assumptions:
                check = QCheckBox(assumption.name); check.setToolTip(assumption.description)
                check.toggled.connect(lambda checked, aid=assumption.id: self._on_assumption(aid, checked))
                acl.addWidget(check); self._assumption_checks[assumption.id] = check
        scroll.setWidget(aw); atl.addWidget(scroll)
        self.right_tabs.addTab(assump_tab, "过滤器假设")
        rec_tab = QWidget(); recl = QVBoxLayout(rec_tab); recl.setContentsMargins(4, 4, 4, 4)
        self.rec_scroll = QScrollArea(); self.rec_scroll.setWidgetResizable(True)
        self.rec_widget = QWidget(); self.rec_layout = QVBoxLayout(self.rec_widget); self.rec_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.rec_scroll.setWidget(self.rec_widget); recl.addWidget(self.rec_scroll, 1)
        self.right_tabs.addTab(rec_tab, "推荐")
        ref_tab = QWidget(); refl = QVBoxLayout(ref_tab); refl.setContentsMargins(4, 4, 4, 4)
        self.ref_box = QPlainTextEdit(); self.ref_box.setReadOnly(True)
        refl.addWidget(self.ref_box, 1)
        self.right_tabs.addTab(ref_tab, "速查")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([350, 640, 480])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _wrap_scroll(self, widget: QWidget) -> QWidget:
        page = QWidget(); layout = QVBoxLayout(page); layout.setContentsMargins(4, 4, 4, 4)
        layout.addWidget(widget)
        return page

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (("Ctrl+Q", self.close), ("Ctrl+Shift+C", self.copy_variant)):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # events
    def _on_engine(self, _index: int) -> None:
        if self._syncing: return
        value = self.engine_combo.currentData()
        if value and self.controller.switch_engine(value):
            self._refresh_all()

    def _on_context(self, _index: int) -> None:
        if self._syncing: return
        value = self.context_combo.currentData()
        if value and self.controller.switch_context(value):
            self._refresh_all()

    def _on_param_mode(self, checked: bool) -> None:
        if self._syncing: return
        self.controller.set_param_mode(bool(checked))
        self.controller.refresh_preview_now(); self.controller.update_status()
        self._refresh_all()

    def _on_param_name(self, text: str) -> None:
        if self._syncing: return
        self.controller.set_param_name(text)
        self.controller.refresh_preview_now(); self.controller.update_status()
        self._refresh_status()

    def _on_input_changed(self) -> None:
        if self._syncing: return
        from PySide6.QtCore import QTimer
        text = self.input_box.toPlainText()
        self.controller.input_changed(text)
        if self._preview_timer is not None:
            self._preview_timer.stop()
        self._preview_timer = QTimer(self); self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(120)
        def apply():
            self.controller.refresh_preview_now()
            self.controller.update_status()
            self._refresh_preview()
        self._preview_timer.timeout.connect(apply)
        self._preview_timer.start()

    def _on_tech_clicked(self, item: QListWidgetItem) -> None:
        tid = item.data(0x0100)
        if tid and self.controller.toggle_transform(tid):
            self.controller.refresh_preview_now(); self.controller.update_status()
            self._refresh_all()

    def _on_template_clicked(self, item: QListWidgetItem) -> None:
        tid = item.data(0x0100)
        if not tid: return
        cursor = self.input_box.textCursor()
        if self.controller.insert_template(tid, cursor.selectionStart(), cursor.selectionEnd()):
            self._sync_input_text()
            self.controller.refresh_preview_now(); self.controller.update_status()
            self._refresh_all()

    def _on_chain_search(self, text: str) -> None:
        if self._syncing: return
        self.controller.set_chain_query(text)
        self._render_chains()

    def _on_chain_clicked(self, item: QListWidgetItem) -> None:
        cid = item.data(0x0100)
        if cid:
            self.controller.select_chain_detail(cid)
            self.chain_detail.setPlainText(self.controller.chain_detail_text)
            self.controller.refresh_preview_now(); self.controller.update_status()
            self._refresh_status()

    def _on_chain_insert(self, cid: str) -> None:
        cursor = self.input_box.textCursor()
        if self.controller.insert_chain(cid, cursor.selectionStart(), cursor.selectionEnd()):
            self._sync_input_text()
            self.controller.refresh_preview_now(); self.controller.update_status()
            self._refresh_all()

    def _on_strategy_clicked(self, item: QListWidgetItem) -> None:
        sid = item.data(0x0100)
        if not sid: return
        cursor = self.input_box.textCursor()
        if self.controller.apply_strategy(sid, cursor.selectionStart(), cursor.selectionEnd()):
            self._sync_input_text()
            self.controller.refresh_preview_now(); self.controller.update_status()
            self._refresh_all()

    def _on_assumption(self, aid: str, checked: bool) -> None:
        if self._syncing: return
        self.controller.toggle_assumption(aid, checked)
        self.controller.refresh_preview_now(); self.controller.update_status()
        self._refresh_all()

    def _on_remove_step(self, index: int) -> None:
        if self.controller.remove_step(index):
            self.controller.refresh_preview_now(); self.controller.update_status()
            self._refresh_all()

    def _on_apply_recommendation(self, rec) -> None:
        if rec.kind == "chain":
            self._on_chain_insert(rec.id)
        else:
            if self.controller.toggle_transform(rec.id):
                self.controller.refresh_preview_now(); self.controller.update_status()
                self._refresh_all()

    def copy_variant(self) -> None:
        text = self.controller.prepare_copy()
        if text:
            self._qapp.clipboard().setText(text)
            self.controller.last_copy_feedback = f"已复制变体（{len(text)} 字符）"
            self.controller.update_status()
            self._refresh_status()

    def _sync_input_text(self) -> None:
        self._syncing = True
        self.input_box.setPlainText(self.controller.input_text)
        self._syncing = False

    # render
    def _render_groups(self, list_widget: QListWidget, groups, *, clickable: bool = True) -> None:
        self._syncing = True
        list_widget.clear()
        for category, items in groups:
            header = QListWidgetItem(f"▸ {category}")
            header.setFlags(header.flags() & ~Qt.ItemFlag.ItemIsEnabled)
            header.setForeground("#7dd3fc") if False else None
            list_widget.addItem(header)
            for view in items:
                mark = "✓ " if getattr(view, "applied", False) else ("⚠ " if getattr(view, "mismatch", False) else "  ")
                item = QListWidgetItem(f"{mark}{view.title}" + (f" — {view.subtitle}" if view.subtitle else ""))
                item.setData(0x0100, view.id)
                item.setToolTip(getattr(view, "tooltip", ""))
                list_widget.addItem(item)
        self._syncing = False

    def _render_chains(self) -> None:
        self._syncing = True
        self.chain_list.clear()
        for category, items in self.controller.chain_groups():
            header = QListWidgetItem(f"▸ {category}")
            header.setFlags(header.flags() & ~Qt.ItemFlag.ItemIsEnabled)
            self.chain_list.addItem(header)
            for view in items:
                item = QListWidgetItem(f"{view.title}" + (f" — {view.subtitle}" if view.subtitle else ""))
                item.setData(0x0100, view.id)
                item.setToolTip(view.tooltip)
                self.chain_list.addItem(item)
        self._syncing = False
        self.chain_detail.setPlainText(self.controller.chain_detail_text)

    def _render_recommendations(self) -> None:
        clear_layout(self.rec_layout)
        transform_recs, chain_recs, conflicts = self.controller.recommendations()
        for rec in list(transform_recs) + list(chain_recs):
            box = QFrame(); box.setObjectName("panel")
            bl = QVBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
            label = QLabel(f"{rec.name} · {rec.reason}\n{rec.note}" if rec.note else f"{rec.name} · {rec.reason}")
            label.setWordWrap(True); bl.addWidget(label)
            if rec.kind == "chain":
                bl.addWidget(make_button(rec.action_label, lambda _c=False, r=rec: self._on_chain_insert(r.id)))
            elif not rec.applied:
                bl.addWidget(make_button(rec.action_label, lambda _c=False, r=rec: self._on_apply_recommendation(r)))
            self.rec_layout.addWidget(box)
        for conflict in conflicts:
            label = QLabel("⚠ " + conflict); label.setWordWrap(True); label.setStyleSheet(f"color: {WARN};")
            self.rec_layout.addWidget(label)
        if not transform_recs and not chain_recs and not conflicts:
            label = QLabel("（暂无推荐）"); label.setStyleSheet(f"color: {MUTED};"); self.rec_layout.addWidget(label)

    def _refresh_preview(self) -> None:
        ctrl = self.controller
        self.preview_box.setPlainText(ctrl.preview_text)
        self.warning_label.setText(ctrl.inline_warning or "语法检查：未发现其他引擎的专有分隔符。")
        self.warning_label.setStyleSheet(f"color: {WARN if ctrl.inline_warning else MUTED};")
        self.fingerprint_label.setText(ctrl.fingerprint_text)
        self.engine_summary.setPlainText(ctrl.engine_summary_full)
        clear_layout(self.chain_layout)
        items = ctrl.applied_chain_items()
        if not items:
            label = QLabel("（未应用技术）"); label.setStyleSheet(f"color: {MUTED};")
            self.chain_layout.addWidget(label)
        else:
            for index, view in enumerate(items):
                self.chain_layout.addWidget(make_button(f"{index + 1}. {view.title} ×", lambda _c=False, i=index: self._on_remove_step(i)))
        self.ref_box.setPlainText(ctrl.engine_summary_full + "\n\n" + ctrl.fingerprint_text)

    def _refresh_status(self) -> None:
        self.status_label.setText(self.controller.status_text)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {TEXT};")

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            idx = self.engine_combo.findData(ctrl.engine.id)
            if idx >= 0: self.engine_combo.setCurrentIndex(idx)
            idx = self.context_combo.findData(ctrl.context.id)
            if idx >= 0: self.context_combo.setCurrentIndex(idx)
            self.param_check.setChecked(bool(ctrl.param_mode))
            if self.param_edit.text() != ctrl.param_name:
                self.param_edit.setText(ctrl.param_name)
            if self.input_box.toPlainText() != ctrl.input_text:
                self.input_box.setPlainText(ctrl.input_text)
            for aid, check in self._assumption_checks.items():
                check.setChecked(aid in ctrl.active_assumptions)
        finally:
            self._syncing = False
        self._render_groups(self.tech_list, ctrl.transform_groups())
        self._render_groups(self.template_list, ctrl.template_groups())
        self._render_chains()
        self._render_groups(self.strategy_list, ctrl.strategy_groups())
        self._render_recommendations()
        ctrl.update_status()
        self._refresh_preview()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


SstiAppQt = SstiGuiApp
