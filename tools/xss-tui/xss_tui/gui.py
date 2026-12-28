"""Qt 6 (PySide6) desktop GUI for xss-tui."""

from __future__ import annotations

from .qt_support import Qt

from .gui_controller import GuiController
from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit, QScrollArea,
    QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout, ensure_qapp,
    fit_window, make_button,
)
from .registry import load_registry


class XssTuiApp(QMainWindow):
    def __init__(self, *, registry=None, context: str = "html_text", browser: str = "chrome",
                 initial_context: str | None = None, initial_browser: str | None = None,
                 project_dir=None, user_dir=None) -> None:
        self._qapp = ensure_qapp("xss-tui")
        super().__init__()
        self.registry = registry if registry is not None else load_registry(project_dir=project_dir, user_dir=user_dir)
        context = initial_context or context
        browser = initial_browser or browser
        self.controller = GuiController(self.registry, initial_context=context, initial_browser=browser)
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._input_timer = None
        self._tech_items: dict[str, QListWidgetItem] = {}
        self._filter_checks: dict[str, QCheckBox] = {}
        self.setWindowTitle("xss-tui")
        fit_window(self, 1520, 940)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_all()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        top = QFrame(); top.setObjectName("panel")
        tl = QVBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6); tl.setSpacing(4)
        r = QHBoxLayout()
        brand = QLabel("xss-tui"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        r.addWidget(brand)
        r.addWidget(QLabel("上下文"))
        self.context_combo = QComboBox()
        for label, val in self.controller.context_options():
            self.context_combo.addItem(label, val)
        self.context_combo.currentIndexChanged.connect(lambda _i: self._set_context(self.context_combo.currentData()))
        r.addWidget(self.context_combo)
        r.addWidget(QLabel("浏览器"))
        self.browser_combo = QComboBox()
        for label, val in self.controller.browser_options():
            self.browser_combo.addItem(label, val)
        self.browser_combo.currentIndexChanged.connect(lambda _i: self._set_browser(self.browser_combo.currentData()))
        r.addWidget(self.browser_combo)
        r.addWidget(QLabel("参数模式"))
        self.param_combo = QComboBox()
        for label, val in self.controller.param_mode_options():
            self.param_combo.addItem(label, val)
        self.param_combo.currentIndexChanged.connect(lambda _i: self._set_param_mode(self.param_combo.currentData()))
        r.addWidget(self.param_combo)
        self.param_name_edit = QLineEdit("q"); self.param_name_edit.setMaximumWidth(90)
        self.param_name_edit.textChanged.connect(self._on_param_name)
        r.addWidget(self.param_name_edit)
        r.addWidget(QLabel("长度上限"))
        self.length_edit = QLineEdit("0"); self.length_edit.setMaximumWidth(60)
        self.length_edit.textChanged.connect(self._on_length)
        r.addWidget(self.length_edit)
        r.addStretch(1)
        r.addWidget(make_button("复制预览 Ctrl+Shift+C", self.copy_preview, primary=True))
        r.addWidget(make_button("退出 Ctrl+Q", self.close))
        tl.addLayout(r)
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False); outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(320)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        self.left_tabs = QTabWidget()
        tech_tab = QWidget(); ttl = QVBoxLayout(tech_tab); ttl.setContentsMargins(4, 4, 4, 4)
        self.tech_list = QListWidget()
        for transform in self.registry.transform_list:
            item = QListWidgetItem(f"[{transform.category}] {transform.name}")
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable); item.setCheckState(Qt.CheckState.Unchecked)
            item.setData(0x0100, transform.id); item.setToolTip(transform.description)
            self.tech_list.addItem(item)
            self._tech_items[transform.id] = item
        self.tech_list.itemChanged.connect(self._on_tech_item)
        ttl.addWidget(self.tech_list, 1)
        self.left_tabs.addTab(tech_tab, "技术")

        strat_tab = QWidget(); stl = QVBoxLayout(strat_tab); stl.setContentsMargins(4, 4, 4, 4)
        self.strategy_list = QListWidget()
        strategies = self.registry.strategies
        if isinstance(strategies, dict):
            strategies = list(strategies.values())
        for strategy in strategies:
            item = QListWidgetItem(f"{strategy.name}\n{getattr(strategy, 'description', '')[:100]}")
            item.setData(0x0100, strategy.id)
            self.strategy_list.addItem(item)
        self.strategy_list.itemClicked.connect(self._on_strategy_clicked)
        stl.addWidget(self.strategy_list, 1)
        self.left_tabs.addTab(strat_tab, "策略")

        tpl_tab = QWidget(); tpl = QVBoxLayout(tpl_tab); tpl.setContentsMargins(4, 4, 4, 4)
        self.template_search = QLineEdit(); self.template_search.setPlaceholderText("搜索模板…")
        self.template_search.textChanged.connect(self._refresh_templates)
        tpl.addWidget(self.template_search)
        self.template_list = QListWidget(); self.template_list.itemClicked.connect(self._on_template_clicked)
        tpl.addWidget(self.template_list, 1)
        self.left_tabs.addTab(tpl_tab, "模板")

        filter_tab = QWidget(); fl = QVBoxLayout(filter_tab); fl.setContentsMargins(4, 4, 4, 4)
        fscroll = QScrollArea(); fscroll.setWidgetResizable(True)
        fw = QWidget(); fcl = QVBoxLayout(fw); fcl.setAlignment(Qt.AlignmentFlag.AlignTop)
        for item in self.registry.filters:
            check = QCheckBox(item.name); check.setToolTip(item.description)
            check.toggled.connect(lambda checked, fid=item.id: self._on_filter(fid, checked))
            fcl.addWidget(check); self._filter_checks[item.id] = check
        fscroll.setWidget(fw); fl.addWidget(fscroll)
        self.left_tabs.addTab(filter_tab, "过滤器假设")
        ll.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6); cl.setSpacing(4)
        cl.addWidget(QLabel("原始输入 / Payload（实时生成变体）"))
        self.input_box = QPlainTextEdit(); self.input_box.setMaximumHeight(140)
        self.input_box.textChanged.connect(self._on_input_changed)
        cl.addWidget(self.input_box)
        eq_row = QHBoxLayout()
        self.equiv_label = QLabel(""); self.equiv_label.setWordWrap(True); self.equiv_label.setStyleSheet(f"color: {MUTED};")
        eq_row.addWidget(self.equiv_label, 1)
        eq_row.addWidget(make_button("应用上下文等价骨架", self._apply_equivalent))
        cl.addLayout(eq_row)
        self.chain_label = QLabel("已应用技术链"); self.chain_label.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.chain_label)
        self.chain_scroll = QScrollArea(); self.chain_scroll.setWidgetResizable(True); self.chain_scroll.setMaximumHeight(56)
        self.chain_widget = QWidget(); self.chain_layout = QHBoxLayout(self.chain_widget)
        self.chain_layout.setContentsMargins(0, 0, 0, 0); self.chain_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.chain_scroll.setWidget(self.chain_widget); cl.addWidget(self.chain_scroll)
        cl.addWidget(QLabel("变体预览（只读）"))
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        cl.addWidget(self.preview_box, 1)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(380)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        ref_tab = QWidget(); refl = QVBoxLayout(ref_tab); refl.setContentsMargins(4, 4, 4, 4)
        self.ref_box = QPlainTextEdit(); self.ref_box.setReadOnly(True)
        refl.addWidget(self.ref_box, 1)
        self.right_tabs.addTab(ref_tab, "参考知识")

        rec_tab = QWidget(); recl = QVBoxLayout(rec_tab); recl.setContentsMargins(4, 4, 4, 4)
        self.rec_scroll = QScrollArea(); self.rec_scroll.setWidgetResizable(True)
        self.rec_widget = QWidget(); self.rec_layout = QVBoxLayout(self.rec_widget); self.rec_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.rec_scroll.setWidget(self.rec_widget); recl.addWidget(self.rec_scroll, 1)
        self.right_tabs.addTab(rec_tab, "推荐")

        codec_tab = QWidget(); codl = QVBoxLayout(codec_tab); codl.setContentsMargins(4, 4, 4, 4)
        codec_row = QHBoxLayout()
        self.codec_combo = QComboBox()
        for label, val in self.controller.codec_options():
            self.codec_combo.addItem(label, val)
        self.codec_combo.currentIndexChanged.connect(self._on_codec)
        codec_row.addWidget(self.codec_combo, 1)
        codec_row.addWidget(make_button("编码", lambda: self._run_codec("encode")))
        codec_row.addWidget(make_button("解码", lambda: self._run_codec("decode")))
        codl.addLayout(codec_row)
        self.codec_result = QPlainTextEdit(); self.codec_result.setReadOnly(True)
        codl.addWidget(self.codec_result, 1)
        self.right_tabs.addTab(codec_tab, "编码/解码")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([340, 640, 480])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (("Ctrl+Q", self.close), ("Ctrl+Shift+C", self.copy_preview)):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # events
    def _set_context(self, value: str | None) -> None:
        if self._syncing or not value: return
        if self.controller.switch_context(value):
            self._refresh_all()

    def _set_browser(self, value: str | None) -> None:
        if self._syncing or not value: return
        if self.controller.switch_browser(value):
            self._refresh_all()

    def _set_param_mode(self, value: str | None) -> None:
        if self._syncing or not value: return
        if self.controller.set_param_mode(value):
            self._refresh_all()

    def _on_param_name(self, text: str) -> None:
        if self._syncing: return
        self.controller.set_param_name(text)
        self._refresh_preview()

    def _on_length(self, text: str) -> None:
        if self._syncing: return
        self.controller.set_length_limit(text)
        self._refresh_preview()

    def _on_tech_item(self, item: QListWidgetItem) -> None:
        if self._syncing: return
        tid = item.data(0x0100)
        if tid:
            self.controller.toggle_transform(tid, item.checkState() == Qt.CheckState.Checked)
            self._refresh_all()

    def _on_strategy_clicked(self, item: QListWidgetItem) -> None:
        sid = item.data(0x0100)
        if sid and self.controller.apply_strategy(sid):
            self._refresh_all()

    def _refresh_templates(self, _text: str | None = None) -> None:
        query = self.template_search.text()
        self.template_list.clear()
        templates = self.controller.filtered_templates(query)
        for template in templates:
            item = QListWidgetItem(f"{template.name} · {template.category}")
            item.setData(0x0100, template); item.setToolTip(getattr(template, "description", ""))
            self.template_list.addItem(item)

    def _on_template_clicked(self, item: QListWidgetItem) -> None:
        template = item.data(0x0100)
        if template is None: return
        skeleton = getattr(template, "skeleton", "")
        self.controller.set_raw_text(skeleton)
        self._syncing = True
        self.input_box.setPlainText(skeleton)
        self._syncing = False
        self.controller.refresh()
        self._refresh_all()

    def _on_filter(self, fid: str, checked: bool) -> None:
        if self._syncing: return
        self.controller.set_filter(fid, bool(checked))
        self._refresh_all()

    def _on_input_changed(self) -> None:
        if self._syncing: return
        from PySide6.QtCore import QTimer
        if self._input_timer is not None:
            self._input_timer.stop()
        self._input_timer = QTimer(self); self._input_timer.setSingleShot(True)
        self._input_timer.setInterval(120)
        def apply():
            self.controller.set_raw_text(self.input_box.toPlainText())
            self.controller.refresh()
            self._refresh_all()
        self._input_timer.timeout.connect(apply)
        self._input_timer.start()

    def _apply_equivalent(self) -> None:
        action, payload = self.controller.context_equivalent(self.input_box.toPlainText())
        if action == "replace" and payload:
            self.controller.set_raw_text(payload)
            self._syncing = True
            self.input_box.setPlainText(payload)
            self._syncing = False
            self.controller.refresh()
            self._refresh_all()

    def _on_remove_step(self, index: int) -> None:
        if self.controller.remove_transform_index(index):
            self._refresh_all()

    def _on_codec(self, _index: int) -> None:
        if self._syncing: return
        cid = self.codec_combo.currentData()
        if cid:
            self.controller.set_codec(cid)

    def _run_codec(self, direction: str) -> None:
        source = self.input_box.toPlainText() or self.controller.preview_text
        ok, result = self.controller.run_codec(direction, source)
        self.codec_result.setPlainText(result)
        self.controller.feedback_message = result if ok else f"编码失败: {result}"
        self._refresh_status()

    def copy_preview(self) -> None:
        text = self.controller.preview_text
        if not text:
            self.controller.feedback_message = "当前预览为空"
        else:
            self._qapp.clipboard().setText(text)
            self.controller.feedback_message = f"已复制预览（{len(text)} 字符）"
        self._refresh_status()

    # render
    def _refresh_preview(self) -> None:
        self.controller.refresh()
        self.preview_box.setPlainText(self.controller.preview_text)
        self._refresh_status()

    def _refresh_status(self) -> None:
        info = self.controller.status_info()
        text = " | ".join(f"{k}: {v}" for k, v in vars(info).items()) if hasattr(info, "__dict__") else str(info)
        self.status_label.setText(self.controller.feedback_message or text)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {TEXT};")

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            idx = self.context_combo.findData(ctrl.context.id)
            if idx >= 0: self.context_combo.setCurrentIndex(idx)
            idx = self.browser_combo.findData(ctrl.browser.id)
            if idx >= 0: self.browser_combo.setCurrentIndex(idx)
            idx = self.param_combo.findData(ctrl.parameter_mode)
            if idx >= 0: self.param_combo.setCurrentIndex(idx)
            if self.param_name_edit.text() != ctrl.param_name:
                self.param_name_edit.setText(ctrl.param_name)
            if self.length_edit.text() != str(ctrl.length_limit):
                self.length_edit.setText(str(ctrl.length_limit))
            if self.input_box.toPlainText() != ctrl.raw_text:
                self.input_box.setPlainText(ctrl.raw_text)
            for tid, item in self._tech_items.items():
                item.setCheckState(Qt.CheckState.Checked if tid in ctrl.selected_techniques else Qt.CheckState.Unchecked)
            for fid, check in self._filter_checks.items():
                check.setChecked(bool(ctrl.filter_state.get(fid, False)))
            idx = self.codec_combo.findData(ctrl.codec_id)
            if idx >= 0: self.codec_combo.setCurrentIndex(idx)
        finally:
            self._syncing = False
        self._refresh_templates()
        self.preview_box.setPlainText(ctrl.preview_text)
        action, suggestion = ctrl.context_equivalent(self.input_box.toPlainText())
        self.equiv_label.setText(
            f"上下文等价骨架：{suggestion}" if action == "replace" and suggestion else ctrl.context_detail_text()
        )
        self.codec_result.setPlainText(ctrl.codec_result_text)
        clear_layout(self.chain_layout)
        names = []
        for tid in ctrl.selected_techniques:
            transform = ctrl.registry.transforms.get(tid) if hasattr(ctrl.registry, "transforms") else self.registry.get_transform(tid)
            names.append(transform.name if transform else tid)
        if not names:
            label = QLabel("（未应用技术）"); label.setStyleSheet(f"color: {MUTED};")
            self.chain_layout.addWidget(label)
        else:
            for index, name in enumerate(names):
                self.chain_layout.addWidget(make_button(f"{index + 1}. {name} ×", lambda _c=False, i=index: self._on_remove_step(i)))
        self.ref_box.setPlainText("\n\n".join([
            self.controller.context_detail_text(),
            self.controller.browser_summary_text(),
            self.controller.csp_waf_text(),
            self.controller.reference_summary_text(),
        ]))
        clear_layout(self.rec_layout)
        rec = ctrl.recommendation_result
        if rec is not None:
            items = getattr(rec, "items", []) or []
            if not items:
                label = QLabel("（暂无推荐）"); label.setStyleSheet(f"color: {MUTED};")
                self.rec_layout.addWidget(label)
            for item in items:
                box = QFrame(); box.setObjectName("panel")
                bl = QVBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
                label = QLabel(f"{getattr(item, 'name', item)}\n{getattr(item, 'reason', '')}")
                label.setWordWrap(True); bl.addWidget(label)
                self.rec_layout.addWidget(box)
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


XssGuiApp = XssTuiApp
