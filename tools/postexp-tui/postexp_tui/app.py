"""Qt 6 (PySide6) desktop GUI for postexp-tui."""

from __future__ import annotations

from .qt_support import Qt

from typing import Any

from .controller import DETAIL_PLACEHOLDER, PanelItem, RecRow, WorkbenchController
from .constants import APP_NAME, APP_TAGLINE, HELP_TEXT
from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit, QScrollArea,
    QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout, ensure_qapp,
    fit_window, make_button,
)


class PostExpApp(QMainWindow):
    def __init__(
        self,
        registry: Any | None = None,
        *,
        initial_service: str = "redis",
        initial_stage: str | None = None,
        initial_echo: str = "direct",
        project_dir: str | None = None,
        user_dir: str | None = None,
    ) -> None:
        self._qapp = ensure_qapp("postexp-tui")
        super().__init__()
        self.controller = WorkbenchController(
            registry, initial_service=initial_service, initial_stage=initial_stage,
            initial_echo=initial_echo, project_dir=project_dir, user_dir=user_dir,
        )
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._input_timer = None
        self._assumption_checks: dict[str, QCheckBox] = {}
        self.setWindowTitle(f"{APP_NAME} — {APP_TAGLINE}")
        fit_window(self, 1480, 900)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_all()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        top = QFrame(); top.setObjectName("panel")
        tl = QHBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6)
        brand = QLabel("postexp-tui"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        tl.addWidget(brand)
        self.service_combo = QComboBox(); self.stage_combo = QComboBox(); self.echo_combo = QComboBox()
        for label, combo, cb in (
            ("服务", self.service_combo, self._on_service),
            ("阶段", self.stage_combo, self._on_stage),
            ("回显", self.echo_combo, self._on_echo),
        ):
            tl.addWidget(QLabel(label)); combo.currentIndexChanged.connect(cb); tl.addWidget(combo)
        self.command_entry = QLineEdit(); self.command_entry.setPlaceholderText("/service redis · /stage write · /echo oob · /apply id · /help")
        self.command_entry.returnPressed.connect(self._on_command_submit)
        tl.addWidget(self.command_entry, 1)
        tl.addWidget(make_button("执行", self._on_command_submit))
        tl.addWidget(make_button("复制预览 Ctrl+C", self.copy_preview))
        tl.addWidget(make_button("帮助 F1", self.show_help))
        tl.addWidget(make_button("退出 Ctrl+Q", self.close))
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False); outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(320)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6); ll.setSpacing(4)
        self.search_edit = QLineEdit(); self.search_edit.setPlaceholderText("搜索 服务/阶段/类别/说明/ID（Ctrl+F）")
        self.search_edit.textChanged.connect(self._on_search)
        ll.addWidget(self.search_edit)
        self.left_tabs = QTabWidget()
        service_tab = QWidget(); stl = QVBoxLayout(service_tab); stl.setContentsMargins(4, 4, 4, 4)
        stl.addWidget(QLabel("指纹提示（仅本地语法对照）"))
        self.service_summary_box = QPlainTextEdit(); self.service_summary_box.setReadOnly(True)
        stl.addWidget(self.service_summary_box, 1)
        self.fingerprint_box = QPlainTextEdit(); self.fingerprint_box.setReadOnly(True); self.fingerprint_box.setMaximumHeight(100)
        stl.addWidget(self.fingerprint_box)
        hint = QLabel("提示：不发送任何请求、不自动判定目标；所有内容均为本地知识对照。")
        hint.setWordWrap(True); hint.setStyleSheet(f"color: {MUTED};"); stl.addWidget(hint)
        self.left_tabs.addTab(service_tab, "服务")
        self.panel_lists: dict[str, QListWidget] = {}
        self.panel_headings: dict[str, QLabel] = {}
        for key, title in (("redis", "Redis"), ("other", "其他"), ("post", "后阶段"), ("template", "模板")):
            page = QWidget(); pl = QVBoxLayout(page); pl.setContentsMargins(4, 4, 4, 4)
            heading = QLabel(""); heading.setWordWrap(True); heading.setStyleSheet(f"color: {MUTED};")
            pl.addWidget(heading)
            widget = QListWidget(); widget.setUniformItemSizes(True)
            widget.itemClicked.connect(self._on_panel_item)
            pl.addWidget(widget, 1)
            self.panel_headings[key] = heading; self.panel_lists[key] = widget
            self.left_tabs.addTab(page, title)
        ll.addWidget(self.left_tabs, 1)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6); cl.setSpacing(4)
        cl.addWidget(QLabel("基础输入（支持 {PLACEHOLDER} 占位符）"))
        self.input_box = QPlainTextEdit(); self.input_box.setMaximumHeight(130)
        self.input_box.textChanged.connect(self._on_input_changed)
        cl.addWidget(self.input_box)
        warn_row = QHBoxLayout()
        self.inline_warning_label = QLabel(""); self.inline_warning_label.setWordWrap(True); self.inline_warning_label.setStyleSheet(f"color: {MUTED};")
        warn_row.addWidget(self.inline_warning_label, 1)
        self.rewrite_button = make_button("应用兼容替换", self._apply_rewrite)
        self.rewrite_button.setEnabled(False); warn_row.addWidget(self.rewrite_button)
        cl.addLayout(warn_row)
        self.chain_label = QLabel("已应用技术链"); self.chain_label.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.chain_label)
        self.chain_scroll = QScrollArea(); self.chain_scroll.setWidgetResizable(True); self.chain_scroll.setMaximumHeight(56)
        self.chain_widget = QWidget(); self.chain_layout = QHBoxLayout(self.chain_widget)
        self.chain_layout.setContentsMargins(0, 0, 0, 0); self.chain_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.chain_scroll.setWidget(self.chain_widget); cl.addWidget(self.chain_scroll)
        cl.addWidget(QLabel("骨架预览（只读）"))
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        cl.addWidget(self.preview_box, 1)
        self.preview_meta = QLabel(""); self.preview_meta.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.preview_meta)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(360)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        filter_tab = QWidget(); fl = QVBoxLayout(filter_tab); fl.setContentsMargins(4, 4, 4, 4)
        fl.addWidget(QLabel("勾选过滤器假设可驱动推荐排序与冲突提示"))
        filtered_scroll = QScrollArea(); filtered_scroll.setWidgetResizable(True)
        fw = QWidget(); fcl = QVBoxLayout(fw); fcl.setAlignment(Qt.AlignmentFlag.AlignTop)
        for assumption in self.controller.assumption_rows():
            check = QCheckBox(assumption.name); check.setToolTip(assumption.description)
            check.toggled.connect(lambda checked, aid=assumption.id: self._on_assumption(aid, checked))
            fcl.addWidget(check); self._assumption_checks[assumption.id] = check
        filtered_scroll.setWidget(fw)
        enc_box = QFrame(); enc_box.setObjectName("panel")
        encl = QVBoxLayout(enc_box); encl.setContentsMargins(6, 4, 6, 4)
        encl.addWidget(QLabel("编码 / 格式辅助"))
        enc_row = QHBoxLayout()
        self.encoder_combo = QComboBox()
        for label, op in self.controller.encoder_operation_options():
            self.encoder_combo.addItem(label, op)
        self.encoder_combo.currentIndexChanged.connect(self._on_encoder_op)
        enc_row.addWidget(self.encoder_combo, 1)
        enc_row.addWidget(make_button("从输入载入", self._encoder_load))
        enc_row.addWidget(make_button("运行", self._encoder_run))
        encl.addLayout(enc_row)
        self.encoder_source = QPlainTextEdit(); self.encoder_source.setMaximumHeight(50)
        self.encoder_source.textChanged.connect(self._on_encoder_source)
        encl.addWidget(self.encoder_source)
        self.encoder_output = QPlainTextEdit(); self.encoder_output.setReadOnly(True); self.encoder_output.setMaximumHeight(50)
        encl.addWidget(self.encoder_output)
        act_row = QHBoxLayout()
        act_row.addWidget(make_button("插入输入", self._encoder_insert_input))
        act_row.addWidget(make_button("插入预览", self._encoder_insert_preview))
        encl.addLayout(act_row)
        self.encoder_status = QLabel(""); self.encoder_status.setStyleSheet(f"color: {MUTED};"); encl.addWidget(self.encoder_status)
        split_layout = QVBoxLayout(); split_layout.addWidget(filtered_scroll, 2); split_layout.addWidget(enc_box, 1)
        holder = QWidget(); holder.setLayout(split_layout); fl.addWidget(holder, 1)
        self.right_tabs.addTab(filter_tab, "过滤与编码")

        rec_tab = QWidget(); recl = QVBoxLayout(rec_tab); recl.setContentsMargins(4, 4, 4, 4)
        self.rec_summary = QLabel(""); self.rec_summary.setWordWrap(True); self.rec_summary.setStyleSheet(f"color: {ACCENT};")
        recl.addWidget(self.rec_summary)
        self.rec_scroll = QScrollArea(); self.rec_scroll.setWidgetResizable(True)
        self.rec_widget = QWidget(); self.rec_layout = QVBoxLayout(self.rec_widget); self.rec_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.rec_scroll.setWidget(self.rec_widget); recl.addWidget(self.rec_scroll, 1)
        self.right_tabs.addTab(rec_tab, "推荐")

        ref_tab = QWidget(); refl = QVBoxLayout(ref_tab); refl.setContentsMargins(4, 4, 4, 4)
        self.ref_list = QListWidget(); self.ref_list.itemClicked.connect(self._on_ref_clicked)
        refl.addWidget(self.ref_list, 1)
        self.ref_detail = QPlainTextEdit(); self.ref_detail.setReadOnly(True); self.ref_detail.setMaximumHeight(120)
        refl.addWidget(self.ref_detail)
        self.right_tabs.addTab(ref_tab, "速查")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([340, 660, 460])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+F", self._focus_search), ("F1", self.show_help),
            ("Ctrl+C", self._on_ctrl_c),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    def _focus_search(self) -> None:
        self.search_edit.setFocus(); self.search_edit.selectAll()

    def _on_ctrl_c(self) -> None:
        widget = self._qapp.focusWidget()
        if isinstance(widget, (QLineEdit, QPlainTextEdit)):
            widget.copy(); return
        self.copy_preview()

    # events
    def _on_service(self, _index: int) -> None:
        if self._syncing: return
        value = self.service_combo.currentData()
        if value and value != self.controller.current_service_id:
            self.controller.switch_service(value); self._refresh_all()

    def _on_stage(self, _index: int) -> None:
        if self._syncing: return
        value = self.stage_combo.currentData()
        if value and value != self.controller.current_stage:
            self.controller.set_stage(value); self._refresh_all()

    def _on_echo(self, _index: int) -> None:
        if self._syncing: return
        value = self.echo_combo.currentData()
        if value and value != self.controller.current_echo:
            self.controller.set_echo_mode(value); self._refresh_all()

    def _on_command_submit(self) -> None:
        raw = self.command_entry.text().strip()
        self.command_entry.clear()
        if raw:
            message = self.controller.execute_command(raw)
            if message:
                self.controller.notify(message)
            self._refresh_all()

    def _on_search(self, text: str) -> None:
        if self._syncing: return
        self.controller.set_search(text)
        self._render_panels()

    def _on_panel_item(self, item: QListWidgetItem) -> None:
        data = item.data(0x0100)
        if not isinstance(data, PanelItem):
            return
        action = data.action_kind
        if action == "switch-service" and data.service_id:
            self.controller.switch_service(data.service_id, auto_tab=False, fallback=True)
        elif action == "vector" and data.preset_id:
            self.controller.apply_vector(data.preset_id)
        elif action == "echo" and data.preset_id:
            self.controller.apply_echo_preset(data.preset_id)
        elif action == "poststage" and data.preset_id:
            self.controller.apply_poststage(data.preset_id)
        elif action == "strategy" and data.preset_id:
            self.controller.apply_strategy(data.preset_id)
        elif action == "template" and data.preset_id:
            self.controller.apply_template(data.preset_id)
        self._refresh_all()

    def _on_input_changed(self) -> None:
        if self._syncing: return
        from PySide6.QtCore import QTimer
        if self._input_timer is not None:
            self._input_timer.stop()
        self._input_timer = QTimer(self); self._input_timer.setSingleShot(True)
        self._input_timer.setInterval(120)
        def apply():
            text = self.input_box.toPlainText()
            if text != self.controller.working_text:
                self.controller.on_user_input_changed(text)
                self.controller.hide_completion()
                self._refresh_all()
        self._input_timer.timeout.connect(apply)
        self._input_timer.start()

    def _apply_rewrite(self) -> None:
        self.controller.apply_compat_rewrite()
        self._sync_input()
        self._refresh_all()

    def _sync_input(self) -> None:
        if self.input_box.toPlainText() != self.controller.working_text:
            self._syncing = True
            self.input_box.setPlainText(self.controller.working_text)
            self._syncing = False

    def _on_assumption(self, aid: str, checked: bool) -> None:
        if self._syncing: return
        self.controller.set_assumption(aid, bool(checked))
        self._refresh_all()

    def _on_remove_step(self, uid: int) -> None:
        self.controller.remove_chain_step(uid)
        self._refresh_all()

    def copy_preview(self) -> None:
        text, ok = self.controller.copy_preview()
        if not text:
            self.controller.copy_feedback = "没有可复制的预览"
        elif ok:
            self._qapp.clipboard().setText(text)
            self.controller.copy_feedback = f"已复制预览（{len(text)} 字符）"
        self._refresh_status()

    def show_help(self) -> None:
        from PySide6.QtWidgets import QDialog
        dialog = QDialog(self); dialog.setWindowTitle("postexp-tui 帮助"); dialog.resize(720, 560)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit(); box.setReadOnly(True); box.setPlainText(HELP_TEXT)
        layout.addWidget(box, 1)
        layout.addWidget(make_button("关闭", dialog.accept, primary=True))
        dialog.exec()

    # recommendations / encoder / ref
    def _on_rec_button(self, row: RecRow) -> None:
        if row.button_kind == "recommend-vector" and row.preset_id:
            self.controller.apply_recommendation(row.preset_id)
        elif row.button_kind == "recommend-echo" and row.preset_id:
            self.controller.apply_echo_preset(row.preset_id)
        self._refresh_all()

    def _on_encoder_op(self, _index: int) -> None:
        if self._syncing: return
        op = self.encoder_combo.currentData()
        if op: self.controller.set_encoder_op(op); self._refresh_all()

    def _on_encoder_source(self) -> None:
        if self._syncing: return
        self.controller.on_encoder_source_changed(self.encoder_source.toPlainText())
        self._refresh_all()

    def _encoder_load(self) -> None:
        self.controller.encoder_follow = True
        self.controller.load_encoder_source_from_input()
        self.controller.run_encoder()
        self._refresh_all()

    def _encoder_run(self) -> None:
        self.controller.run_encoder(); self._refresh_all()

    def _encoder_insert_input(self) -> None:
        cursor = self.input_box.textCursor().position()
        self.controller.insert_encoder_into_input(cursor)
        self._sync_input(); self._refresh_all()

    def _encoder_insert_preview(self) -> None:
        self.controller.insert_encoder_into_preview(); self._refresh_all()

    def _on_ref_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(0x0100)
        if not isinstance(data, tuple):
            return
        kind, service_id, row = data
        if kind == "service":
            self.ref_detail.setPlainText(self.controller.service_detail_text(service_id))
        else:
            self.ref_detail.setPlainText(self.controller.version_detail_text(service_id, row))

    # render
    def _fill_panel(self, key: str, heading: str, items: list[PanelItem]) -> None:
        self.panel_headings[key].setText(heading)
        widget = self.panel_lists[key]
        widget.clear()
        for entry in items:
            if entry.kind in ("heading", "muted"):
                item = QListWidgetItem(entry.label)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                widget.addItem(item)
                continue
            item = QListWidgetItem(entry.label)
            item.setData(0x0100, entry)
            item.setToolTip(entry.tooltip)
            widget.addItem(item)

    def _render_panels(self) -> None:
        ctrl = self.controller
        if hasattr(ctrl, "search_query") and ctrl.search_query:
            # when searching, "redis" panel holds global search results and "other" mirrors them
            heading, items = ctrl.vector_panel("redis")
            self._fill_panel("redis", heading, items)
            self._fill_panel("other", heading, items)
        else:
            self._fill_panel("redis", *ctrl.vector_panel("redis"))
            self._fill_panel("other", *ctrl.vector_panel("other"))
        self._fill_panel("post", *ctrl.poststage_panel())
        self._fill_panel("template", *ctrl.template_panel())

    def _render_recommendations(self) -> None:
        view = self.controller.recommendation_view()
        self.rec_summary.setText(view.summary)
        clear_layout(self.rec_layout)
        for entry in view.entries:
            if entry.kind == "heading":
                label = QLabel(entry.text); label.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
                self.rec_layout.addWidget(label); continue
            if entry.kind == "warning":
                label = QLabel("⚠ " + entry.text); label.setWordWrap(True); label.setStyleSheet(f"color: {WARN};")
                self.rec_layout.addWidget(label); continue
            if entry.kind == "muted":
                label = QLabel(entry.text); label.setWordWrap(True); label.setStyleSheet(f"color: {MUTED};")
                self.rec_layout.addWidget(label); continue
            box = QFrame(); box.setObjectName("panel")
            bl = QVBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
            label = QLabel(entry.text); label.setWordWrap(True); bl.addWidget(label)
            if entry.row is not None and entry.row.button_label:
                bl.addWidget(make_button(entry.row.button_label, lambda _c=False, r=entry.row: self._on_rec_button(r)))
            self.rec_layout.addWidget(box)

    def _render_reference(self) -> None:
        ctrl = self.controller
        self.ref_list.clear()
        for index, (service_id, columns) in enumerate(ctrl.service_diff_rows()):
            name = ctrl.registry.services[service_id].name if service_id in ctrl.registry.services else service_id
            item = QListWidgetItem(f"服务差异 · {name}")
            item.setData(0x0100, ("service", service_id, None))
            self.ref_list.addItem(item)
        for service_id, label, row, _cols in ctrl.build_version_rows():
            item = QListWidgetItem(f"版本依赖 · {label}")
            item.setData(0x0100, ("version", service_id, row))
            self.ref_list.addItem(item)
        self.ref_detail.setPlainText("选中一行查看服务差异 / 版本依赖详情。")

    def _render_encoder(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            idx = self.encoder_combo.findData(ctrl.encoder_op)
            if idx >= 0: self.encoder_combo.setCurrentIndex(idx)
            if self.encoder_source.toPlainText() != ctrl.encoder_source:
                self.encoder_source.setPlainText(ctrl.encoder_source)
        finally:
            self._syncing = False
        self.encoder_output.setPlainText(ctrl.encoder_output)
        self.encoder_status.setText(ctrl.encoder_status)

    def _refresh_status(self) -> None:
        snap = self.controller.encoder_status
        text = self.controller.status_text()
        self.status_label.setText(text)
        report = getattr(self.controller, "report", None)
        color = WARN if (report is not None and getattr(report, "warnings", None)) else TEXT
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            self.service_combo.clear()
            for label, value in ctrl.service_options():
                self.service_combo.addItem(label, value)
            idx = self.service_combo.findData(ctrl.current_service_id)
            if idx >= 0: self.service_combo.setCurrentIndex(idx)
            self.stage_combo.clear()
            for label, value in ctrl.stage_options():
                self.stage_combo.addItem(label, value)
            idx = self.stage_combo.findData(ctrl.current_stage)
            if idx >= 0: self.stage_combo.setCurrentIndex(idx)
            self.echo_combo.clear()
            for label, value in ctrl.echo_options():
                self.echo_combo.addItem(label, value)
            idx = self.echo_combo.findData(ctrl.current_echo)
            if idx >= 0: self.echo_combo.setCurrentIndex(idx)
            selected_ids = set(ctrl.selected_assumption_ids())
            for aid, check in self._assumption_checks.items():
                check.setChecked(aid in selected_ids)
        finally:
            self._syncing = False
        self._sync_input()
        self.preview_box.setPlainText(ctrl.last_preview)
        self.preview_meta.setText(ctrl.preview_meta_text())
        warning, show = ctrl.inline_warning()
        self.inline_warning_label.setText(warning)
        self.inline_warning_label.setStyleSheet(f"color: {WARN if show else MUTED};")
        self.rewrite_button.setEnabled(ctrl.current_compat_hint() is not None)
        self.service_summary_box.setPlainText(ctrl.service_summary_text())
        self.fingerprint_box.setPlainText(ctrl.fingerprint_text())
        clear_layout(self.chain_layout)
        tags = ctrl.chain_tags()
        self.chain_label.setText(f"已应用技术链（{len(tags)} 步 · 点击 × 移除）")
        if not tags:
            label = QLabel("（尚未应用技术）"); label.setStyleSheet(f"color: {MUTED};")
            self.chain_layout.addWidget(label)
        else:
            for tag in tags:
                self.chain_layout.addWidget(make_button(tag.label, lambda _c=False, uid=tag.uid: self._on_remove_step(uid)))
        self._render_panels()
        self._render_recommendations()
        self._render_reference()
        self._render_encoder()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


if __name__ == "__main__":
    PostExpApp().mainloop()
