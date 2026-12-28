"""Qt 6 (PySide6) desktop GUI for ssrf-tui (thin view over WorkbenchController)."""

from __future__ import annotations

from .qt_support import Qt

from typing import Callable

from .catalog import MODE_OPTIONS, PROTOCOL_OPTIONS
from .controller import DEFAULT_BASE, WorkbenchController, next_placeholder_span, placeholder_spans
from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT,
    FontScale, QCheckBox, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit,
    QScrollArea, QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout,
    ensure_qapp, fit_window, make_button,
)


class SsrfGuiApp(QMainWindow):
    def __init__(self, registry=None) -> None:
        self._qapp = ensure_qapp("ssrf-tui")
        super().__init__()
        self.controller = WorkbenchController(registry)
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._tech_items: dict[str, QListWidgetItem] = {}
        self._assumption_items: dict[str, QListWidgetItem] = {}
        self.setWindowTitle("ssrf-tui")
        fit_window(self, 1500, 950)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_all()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        banner = QLabel("ssrf-tui ｜ 离线 SSRF URL 变形工作台 ｜ 仅限授权测试 · 不发送请求 · 不做 DNS 解析")
        banner.setStyleSheet(f"color: {ACCENT}; font-weight: bold; background: {CARD}; padding: 5px;")
        outer.addWidget(banner)
        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(320)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        self.left_tabs = QTabWidget()
        tech_tab = QWidget(); ttl = QVBoxLayout(tech_tab); ttl.setContentsMargins(4, 4, 4, 4)
        self.tech_list = QListWidget()
        reg = self.controller.registry
        for category, label, transforms in reg.grouped_transforms():
            header = QListWidgetItem(f"▸ {label} · {len(transforms)} 项")
            header.setFlags(header.flags() & ~Qt.ItemFlag.ItemIsEnabled)
            self.tech_list.addItem(header)
            for transform in transforms:
                item = QListWidgetItem(f"    {transform.name}")
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)  # ItemIsUserCheckable
                item.setCheckState(Qt.CheckState.Unchecked)
                item.setData(0x0100, transform.id)
                item.setToolTip(transform.description)
                self.tech_list.addItem(item)
                self._tech_items[transform.id] = item
        self.tech_list.itemChanged.connect(self._on_tech_item_changed)
        ttl.addWidget(self.tech_list, 1)
        self.left_tabs.addTab(tech_tab, "技术")

        tpl_tab = QWidget(); tl2 = QVBoxLayout(tpl_tab); tl2.setContentsMargins(4, 4, 4, 4)
        self.template_list = QListWidget()
        for template in reg.templates.values():
            item = QListWidgetItem(f"{template.name} · {template.category}\n{template.template}")
            item.setData(0x0100, template.id); item.setToolTip(template.description)
            self.template_list.addItem(item)
        self.template_list.itemClicked.connect(self._on_template_clicked)
        tl2.addWidget(self.template_list, 1)
        self.left_tabs.addTab(tpl_tab, "模板")

        strat_tab = QWidget(); stl = QVBoxLayout(strat_tab); stl.setContentsMargins(4, 4, 4, 4)
        self.strategy_list = QListWidget()
        for strategy in reg.strategies.values():
            item = QListWidgetItem(f"{strategy.name}\n{strategy.scenario}")
            item.setData(0x0100, strategy.id); item.setToolTip(strategy.description)
            self.strategy_list.addItem(item)
        self.strategy_list.itemClicked.connect(lambda item: self.apply_strategy(item.data(0x0100)))
        stl.addWidget(self.strategy_list, 1)
        self.left_tabs.addTab(strat_tab, "策略")
        ll.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6); cl.setSpacing(4)
        ctrl_row = QHBoxLayout()
        ctrl_row.addWidget(QLabel("模式"))
        self.mode_combo = QComboBox()
        for label, val in MODE_OPTIONS:
            self.mode_combo.addItem(label, val)
        self.mode_combo.currentIndexChanged.connect(lambda _i: self._set_mode(self.mode_combo.currentData()))
        ctrl_row.addWidget(self.mode_combo)
        ctrl_row.addWidget(QLabel("协议"))
        self.protocol_combo = QComboBox()
        for label, val in PROTOCOL_OPTIONS:
            self.protocol_combo.addItem(label, val)
        self.protocol_combo.currentIndexChanged.connect(lambda _i: self._set_protocol(self.protocol_combo.currentData()))
        ctrl_row.addWidget(self.protocol_combo)
        ctrl_row.addWidget(QLabel("参数名"))
        self.param_edit = QLineEdit(); self.param_edit.setMaximumWidth(120)
        self.param_edit.textChanged.connect(self._on_param_changed)
        ctrl_row.addWidget(self.param_edit)
        cl.addLayout(ctrl_row)

        cl.addWidget(QLabel("基础 URL / 参数值（参数包装模式下按参数名生成变体）"))
        self.input_box = QPlainTextEdit(); self.input_box.setMaximumHeight(100)
        self.input_box.textChanged.connect(self._on_input_changed)
        cl.addWidget(self.input_box)
        chain_head = QHBoxLayout()
        self.chain_label = QLabel("已应用技术链"); self.chain_label.setStyleSheet(f"color: {MUTED};")
        chain_head.addWidget(self.chain_label, 1)
        chain_head.addWidget(make_button("清空技术链", self.clear_chain, danger=True))
        chain_head.addWidget(make_button("复制当前变体 Ctrl+Shift+C", self.copy_variant, primary=True))
        cl.addLayout(chain_head)
        self.chain_scroll = QScrollArea(); self.chain_scroll.setWidgetResizable(True); self.chain_scroll.setMaximumHeight(64)
        self.chain_widget = QWidget(); self.chain_layout = QHBoxLayout(self.chain_widget)
        self.chain_layout.setContentsMargins(0, 0, 0, 0); self.chain_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.chain_scroll.setWidget(self.chain_widget); cl.addWidget(self.chain_scroll)
        cl.addWidget(QLabel("变体预览（只读）"))
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        cl.addWidget(self.preview_box, 1)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(360)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        assump_tab = QWidget(); atl = QVBoxLayout(assump_tab); atl.setContentsMargins(4, 4, 4, 4)
        hint = QLabel("只勾选对目标成立的假设；它们影响推荐排序与冲突提示。")
        hint.setWordWrap(True); hint.setStyleSheet(f"color: {MUTED};"); atl.addWidget(hint)
        self.assumption_list = QListWidget()
        for assumption in reg.assumptions.values():
            item = QListWidgetItem(assumption.name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable); item.setCheckState(Qt.CheckState.Unchecked)
            item.setData(0x0100, assumption.id); item.setToolTip(assumption.description)
            self.assumption_list.addItem(item)
            self._assumption_items[assumption.id] = item
        self.assumption_list.itemChanged.connect(self._on_assumption_changed)
        atl.addWidget(self.assumption_list, 1)
        self.right_tabs.addTab(assump_tab, "过滤器假设")

        rec_tab = QWidget(); recl = QVBoxLayout(rec_tab); recl.setContentsMargins(4, 4, 4, 4)
        self.rec_summary = QLabel(""); self.rec_summary.setWordWrap(True); self.rec_summary.setStyleSheet(f"color: {ACCENT};")
        recl.addWidget(self.rec_summary)
        self.rec_rationale = QLabel(""); self.rec_rationale.setWordWrap(True); self.rec_rationale.setStyleSheet(f"color: {MUTED};")
        recl.addWidget(self.rec_rationale)
        self.rec_scroll = QScrollArea(); self.rec_scroll.setWidgetResizable(True)
        self.rec_widget = QWidget(); self.rec_layout = QVBoxLayout(self.rec_widget); self.rec_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.rec_scroll.setWidget(self.rec_widget); recl.addWidget(self.rec_scroll, 1)
        self.right_tabs.addTab(rec_tab, "推荐")

        qr_tab = QWidget(); qrl = QVBoxLayout(qr_tab); qrl.setContentsMargins(4, 4, 4, 4)
        self.quickref_search = QLineEdit(); self.quickref_search.setPlaceholderText("搜索技术速查…")
        self.quickref_search.textChanged.connect(self._on_quickref_search)
        qrl.addWidget(self.quickref_search)
        self.quickref_list = QListWidget(); self.quickref_list.setMaximumHeight(160)
        self.quickref_list.itemClicked.connect(self._on_quickref_selected)
        qrl.addWidget(self.quickref_list)
        self.quickref_detail = QPlainTextEdit(); self.quickref_detail.setReadOnly(True)
        qrl.addWidget(self.quickref_detail, 1)
        self.quickref_apply_button = make_button("应用所选技术", self._apply_quickref, primary=True)
        qrl.addWidget(self.quickref_apply_button)
        self.right_tabs.addTab(qr_tab, "速查")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([350, 640, 460])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (("Ctrl+Q", self.close), ("Ctrl+Shift+C", self.copy_variant)):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # events ---------------------------------------------------------------
    def _set_mode(self, value: str | None) -> None:
        if self._syncing or not value:
            return
        if self.controller.set_mode(value):
            self._refresh_all()

    def _set_protocol(self, value: str | None) -> None:
        if self._syncing or not value:
            return
        if self.controller.set_protocol(value):
            self.controller.compute_recommendation()
            self._refresh_all()

    def _on_param_changed(self, text: str) -> None:
        if self._syncing:
            return
        self.controller.set_param_name(text)
        self._refresh_status()

    def _on_input_changed(self) -> None:
        if self._syncing:
            return
        self.controller.set_base_text(self.input_box.toPlainText())
        self._refresh_center()
        self._refresh_status()

    def _on_tech_item_changed(self, item: QListWidgetItem) -> None:
        if self._syncing:
            return
        tid = item.data(0x0100)
        if not tid:
            return
        if item.checkState() == Qt.CheckState.Checked:
            self.controller.add_transform(tid)
        else:
            self.controller.remove_transform_by_id(tid)
        self._refresh_all()

    def _on_assumption_changed(self, item: QListWidgetItem) -> None:
        if self._syncing:
            return
        aid = item.data(0x0100)
        if not aid:
            return
        self.controller.set_assumption(aid, item.checkState() == Qt.CheckState.Checked)
        self.controller.compute_recommendation()
        self._refresh_all()

    def _on_template_clicked(self, item: QListWidgetItem) -> None:
        tid = item.data(0x0100)
        if not tid:
            return
        template = self.controller.insert_template(tid)
        if template is not None:
            self._syncing = True
            self.input_box.setPlainText(template.template)
            self._syncing = False
            first = placeholder_spans(template.template)
            if first:
                cursor = self.input_box.textCursor()
                cursor.setPosition(first[0][0]); cursor.setPosition(first[0][1], cursor.MoveMode.KeepAnchor)
                self.input_box.setTextCursor(cursor)
            self.controller.set_base_text(template.template)
            self._refresh_all()

    def apply_strategy(self, sid: str | None) -> None:
        if sid and self.controller.apply_strategy(sid):
            self._refresh_all()

    def remove_chain_step(self, index: int) -> None:
        if self.controller.remove_chain_step(index):
            self._refresh_all()

    def clear_chain(self) -> None:
        if self.controller.clear_chain():
            self._refresh_all()

    def copy_variant(self) -> None:
        feedback = self.controller.copy_current_variant(lambda text: self._qapp.clipboard().setText(text))
        if feedback:
            self.controller.feedback = feedback
        self._refresh_status()

    def _on_quickref_search(self, text: str) -> None:
        if self._syncing:
            return
        transforms = self.controller.search_quickref(text)
        self.quickref_list.clear()
        for transform in transforms:
            item = QListWidgetItem(transform.name)
            item.setData(0x0100, transform.id)
            self.quickref_list.addItem(item)
        self.quickref_detail.setPlainText(self.controller.quickref_detail_text())
        label, enabled = self.controller.quickref_apply_state()
        self.quickref_apply_button.setText(label)
        self.quickref_apply_button.setEnabled(bool(enabled))

    def _on_quickref_selected(self, item: QListWidgetItem) -> None:
        self.controller.select_quickref(item.data(0x0100))
        self.quickref_detail.setPlainText(self.controller.quickref_detail_text())
        label, enabled = self.controller.quickref_apply_state()
        self.quickref_apply_button.setText(label)
        self.quickref_apply_button.setEnabled(bool(enabled))

    def _apply_quickref(self) -> None:
        if self.controller.apply_quickref_selection():
            self._refresh_all()

    # render ---------------------------------------------------------------
    def _refresh_status(self) -> None:
        self.status_label.setText(self.controller.status_text())
        line, warning = self.controller.status_lines()
        color = ERR if "error" in (self.controller.pipeline_result.error or "").lower() else (WARN_COLOR if warning else TEXT)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")

    def _refresh_center(self) -> None:
        ctrl = self.controller
        self.preview_box.setPlainText(ctrl.preview_text)
        clear_layout(self.chain_layout)
        labels = ctrl.chain_labels()
        if not labels:
            label = QLabel("尚未应用技术"); label.setStyleSheet(f"color: {MUTED};")
            self.chain_layout.addWidget(label)
        else:
            for index, name in enumerate(labels):
                button = make_button(f"{index + 1}. {name} ×", lambda _c=False, i=index: self.remove_chain_step(i))
                self.chain_layout.addWidget(button)

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            idx = self.mode_combo.findData(ctrl.mode)
            if idx >= 0: self.mode_combo.setCurrentIndex(idx)
            idx = self.protocol_combo.findData(ctrl.protocol)
            if idx >= 0: self.protocol_combo.setCurrentIndex(idx)
            if self.param_edit.text() != ctrl.param_name:
                self.param_edit.setText(ctrl.param_name)
            if self.input_box.toPlainText() != ctrl.base_text:
                self.input_box.setPlainText(ctrl.base_text)
            for tid, item in self._tech_items.items():
                item.setCheckState(Qt.CheckState.Checked if tid in ctrl.chain else Qt.CheckState.Unchecked)
            for aid, item in self._assumption_items.items():
                item.setCheckState(Qt.CheckState.Checked if aid in ctrl.assumptions else Qt.CheckState.Unchecked)
        finally:
            self._syncing = False
        self._refresh_center()
        self.rec_summary.setText(ctrl.recommendation_summary())
        self.rec_rationale.setText(ctrl.rationale_text())
        clear_layout(self.rec_layout)
        for rec in ctrl.recommendation_display_items():
            box = QFrame(); box.setObjectName("panel")
            bl = QVBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
            label = QLabel(f"{rec.transform.name} · {rec.transform.category}")
            label.setWordWrap(True); bl.addWidget(label)
            if rec.reasons:
                reason = QLabel("；".join(rec.reasons)); reason.setWordWrap(True); reason.setStyleSheet(f"color: {MUTED};")
                bl.addWidget(reason)
            bl.addWidget(make_button("应用该技术", lambda _c=False, tid=rec.transform.id: self._apply_recommendation(tid)))
            self.rec_layout.addWidget(box)
        if not ctrl.recommendation_display_items():
            empty = QLabel("（暂无推荐）"); empty.setStyleSheet(f"color: {MUTED};"); self.rec_layout.addWidget(empty)
        self._refresh_status()

    def _apply_recommendation(self, tid: str) -> None:
        if self.controller.add_transform(tid):
            self.controller.compute_recommendation()
            self._refresh_all()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


WARN_COLOR = "#fbbf24"
SsrfTuiApp = SsrfGuiApp
