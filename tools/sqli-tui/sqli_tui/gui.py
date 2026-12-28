"""Qt 6 (PySide6) desktop GUI for sqli-tui."""

from __future__ import annotations

from .qt_support import Qt

from pathlib import Path

from .gui_controller import SqliController, format_candidate
from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit,
    QSplitter, QTabWidget, QVBoxLayout, QWidget, ensure_qapp, fit_window,
    make_button,
)


class _SqlEditor(QPlainTextEdit):
    """PlainTextEdit that forwards completion-related keys to the app."""

    def __init__(self, on_key) -> None:
        super().__init__()
        self._on_key = on_key

    def keyPressEvent(self, event) -> None:
        if self._on_key(event):
            return
        super().keyPressEvent(event)


class SqliGuiApp(QMainWindow):
    def __init__(self, *, initial_dialect: str = "mysql", project_dir: Path | str | None = None,
                 user_dir: Path | str | None = None) -> None:
        self._qapp = ensure_qapp("sqli-tui")
        super().__init__()
        self.controller = SqliController(
            initial_dialect=initial_dialect, project_dir=project_dir, user_dir=user_dir,
        )
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._editor_timer = None
        self._function_presets: list = []
        self.setWindowTitle("sqli-tui")
        fit_window(self, 1500, 900)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_all()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        top = QFrame(); top.setObjectName("panel")
        tl = QVBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6); tl.setSpacing(4)
        r = QHBoxLayout()
        brand = QLabel("sqli-tui"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        r.addWidget(brand)
        r.addWidget(QLabel("方言"))
        self.dialect_combo = QComboBox()
        for dialect_id, label in self._dialect_options():
            self.dialect_combo.addItem(label, dialect_id)
        self.dialect_combo.currentIndexChanged.connect(self._on_dialect)
        r.addWidget(self.dialect_combo)
        self.command_edit = QLineEdit()
        self.command_edit.setPlaceholderText("/db mysql|mssql|...  ·  /adapt  ·  /reference  ·  /help")
        self.command_edit.returnPressed.connect(self._on_command)
        r.addWidget(self.command_edit, 1)
        r.addWidget(make_button("执行", self._on_command))
        self.completion_check = QCheckBox("自动补全")
        self.completion_check.toggled.connect(self._on_completion_toggle)
        r.addWidget(self.completion_check)
        r.addWidget(make_button("兼容改写", self._on_adapt))
        r.addWidget(make_button("复制变体 Ctrl+Shift+C", self.copy_text, primary=True))
        r.addWidget(make_button("退出 Ctrl+Q", self.close))
        tl.addLayout(r)
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False); outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(320)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        self.left_tabs = QTabWidget()
        quick_tab = QWidget(); ql = QVBoxLayout(quick_tab); ql.setContentsMargins(4, 4, 4, 4)
        self.quick_list = QListWidget()
        for index, fragment in enumerate(self.controller.quick_injections()):
            item = QListWidgetItem(fragment.replace("\n", " ⏎ "))
            item.setData(0x0100, index); item.setToolTip(fragment)
            self.quick_list.addItem(item)
        self.quick_list.itemClicked.connect(self._on_quick_clicked)
        ql.addWidget(self.quick_list, 1)
        self.left_tabs.addTab(quick_tab, "快速注入")

        fn_tab = QWidget(); fl = QVBoxLayout(fn_tab); fl.setContentsMargins(4, 4, 4, 4)
        self.function_search = QLineEdit(); self.function_search.setPlaceholderText("搜索函数预设…")
        self.function_search.textChanged.connect(self._refresh_functions)
        fl.addWidget(self.function_search)
        self.function_title_label = QLabel(""); self.function_title_label.setStyleSheet(f"color: {MUTED};")
        fl.addWidget(self.function_title_label)
        self.function_list = QListWidget(); self.function_list.itemClicked.connect(self._on_function_clicked)
        fl.addWidget(self.function_list, 1)
        self.left_tabs.addTab(fn_tab, "函数预设")

        meta_tab = QWidget(); ml = QVBoxLayout(meta_tab); ml.setContentsMargins(4, 4, 4, 4)
        self.metadata_list = QListWidget()
        for query in self.controller.metadata_queries():
            item = QListWidgetItem(f"{query.name} · {query.category}")
            item.setData(0x0100, query); item.setToolTip(query.query if hasattr(query, "query") else getattr(query, "template", ""))
            self.metadata_list.addItem(item)
        self.metadata_list.itemClicked.connect(self._on_metadata_clicked)
        ml.addWidget(self.metadata_list, 1)
        self.left_tabs.addTab(meta_tab, "元数据")
        ll.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6); cl.setSpacing(4)
        self.context_issue_label = QLabel(""); self.context_issue_label.setWordWrap(True); self.context_issue_label.setStyleSheet(f"color: {MUTED};")
        cl.addWidget(self.context_issue_label)
        cl.addWidget(QLabel("SQL 编辑器（实时分析补全；占位符可 Tab 跳转）"))
        self.editor = _SqlEditor(self._on_editor_key); self.editor.setMinimumHeight(180)
        self.editor.textChanged.connect(self._on_editor_changed)
        cl.addWidget(self.editor, 1)
        self.completion_list = QListWidget(); self.completion_list.setMaximumHeight(120)
        self.completion_list.itemClicked.connect(self._on_completion_clicked)
        self.completion_list.hide(); cl.addWidget(self.completion_list)
        cl.addWidget(QLabel("当前 SQL 变体（只读）"))
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        cl.addWidget(self.preview_box, 1)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(360)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        ref_tab = QWidget(); rfl = QVBoxLayout(ref_tab); rfl.setContentsMargins(4, 4, 4, 4)
        self.reference_box = QPlainTextEdit(); self.reference_box.setReadOnly(True)
        rfl.addWidget(self.reference_box, 1)
        self.right_tabs.addTab(ref_tab, "方言速查")

        meta_info_tab = QWidget(); mil = QVBoxLayout(meta_info_tab); mil.setContentsMargins(4, 4, 4, 4)
        self.meta_info_box = QPlainTextEdit(); self.meta_info_box.setReadOnly(True)
        mil.addWidget(self.meta_info_box, 1)
        self.right_tabs.addTab(meta_info_tab, "注入知识")

        waf_tab = QWidget(); wl = QVBoxLayout(waf_tab); wl.setContentsMargins(4, 4, 4, 4)
        waf_row = QHBoxLayout(); waf_row.addWidget(QLabel("WAF 配置"))
        self.waf_combo = QComboBox()
        for profile in self.controller.waf_profiles():
            self.waf_combo.addItem(profile.name, profile.name)
        self.waf_combo.currentIndexChanged.connect(self._on_waf_profile)
        waf_row.addWidget(self.waf_combo, 1)
        waf_row.addWidget(make_button("运行 WAF 变换", self._run_waf, primary=True))
        wl.addLayout(waf_row)
        self.waf_desc = QLabel(""); self.waf_desc.setWordWrap(True); self.waf_desc.setStyleSheet(f"color: {MUTED};")
        wl.addWidget(self.waf_desc)
        self.waf_result = QPlainTextEdit(); self.waf_result.setReadOnly(True)
        wl.addWidget(self.waf_result, 1)
        self.right_tabs.addTab(waf_tab, "WAF")

        preset_tab = QWidget(); ptl = QVBoxLayout(preset_tab); ptl.setContentsMargins(4, 4, 4, 4)
        self.preset_box = QPlainTextEdit(); self.preset_box.setReadOnly(True)
        ptl.addWidget(self.preset_box, 1)
        self.right_tabs.addTab(preset_tab, "预设")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([340, 640, 460])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _dialect_options(self) -> list[tuple[str, str]]:
        from .dialects import get_dialect  # type: ignore

        result = []
        repo = self.controller.repository
        for dialect_id in ("mysql", "mssql", "postgresql", "oracle", "sqlite"):
            try:
                result.append((dialect_id, get_dialect(dialect_id).display_name))
            except Exception:
                result.append((dialect_id, dialect_id))
        return result

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (("Ctrl+Q", self.close), ("Ctrl+Shift+C", self.copy_text)):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # events ---------------------------------------------------------------
    def _apply_update(self, update) -> None:
        if update is None:
            return
        ctrl = self.controller
        ctrl.text = update.text
        ctrl.cursor_offset = update.cursor_offset
        ctrl.selection = update.selection
        if update.feedback:
            ctrl.set_feedback(update.feedback)
        self._syncing = True
        self.editor.setPlainText(update.text)
        cursor = self.editor.textCursor()
        cursor.setPosition(min(update.cursor_offset, len(update.text)))
        if update.selection is not None:
            start, end = update.selection
            cursor.setPosition(max(0, start))
            cursor.setPosition(min(len(update.text), end), cursor.MoveMode.KeepAnchor)
        self.editor.setTextCursor(cursor)
        self._syncing = False
        self._refresh_after_edit()

    def _on_editor_changed(self) -> None:
        if self._syncing:
            return
        from PySide6.QtCore import QTimer
        if self._editor_timer is not None:
            self._editor_timer.stop()
        self._editor_timer = QTimer(self); self._editor_timer.setSingleShot(True)
        self._editor_timer.setInterval(120)
        def apply():
            ctrl = self.controller
            text = self.editor.toPlainText()
            cursor = self.editor.textCursor()
            sel = None
            if cursor.hasSelection():
                sel = (cursor.selectionStart(), cursor.selectionEnd())
            ctrl.handle_editor_change(text, cursor.position(), selection=sel)
            ctrl.update_cursor_state(cursor.position(), sel)
            if ctrl.completion_enabled:
                ctrl.compute_candidates(text, cursor.position())
            self._refresh_after_edit()
        self._editor_timer.timeout.connect(apply)
        self._editor_timer.start()

    def _update_completion_popup(self) -> None:
        ctrl = self.controller
        self.completion_list.clear()
        if not ctrl.completion_visible or not ctrl.completion_candidates:
            self.completion_list.hide(); return
        for index, candidate in enumerate(ctrl.completion_candidates):
            item = QListWidgetItem(format_candidate(candidate))
            item.setData(0x0100, index)
            self.completion_list.addItem(item)
            if index == ctrl.completion_highlight:
                self.completion_list.setCurrentItem(item)
        self.completion_list.show()

    def _refresh_completion(self, *, manual: bool = False) -> None:
        ctrl = self.controller
        text = self.editor.toPlainText()
        cursor = self.editor.textCursor()
        sel = None
        if cursor.hasSelection():
            sel = (cursor.selectionStart(), cursor.selectionEnd())
        ctrl.update_cursor_state(cursor.position(), sel)
        if not ctrl.completion_enabled:
            ctrl.close_completion(); self._update_completion_popup(); return
        ctrl.compute_candidates(text, cursor.position())
        if manual and not ctrl.completion_visible:
            ctrl.set_feedback("当前位置没有可用补全候选")
        self._update_completion_popup()
        self._refresh_status()

    def _on_editor_key(self, event) -> bool:
        from PySide6.QtCore import Qt
        ctrl = self.controller
        key = event.key()
        mods = event.modifiers()
        if key == Qt.Key.Key_Space and (mods & Qt.KeyboardModifier.ControlModifier):
            self._refresh_completion(manual=True)
            return True
        if ctrl.completion_visible and ctrl.completion_candidates:
            count = len(ctrl.completion_candidates)
            if key == Qt.Key.Key_Down:
                ctrl.completion_highlight = (ctrl.completion_highlight + 1) % count
                self._update_completion_popup(); return True
            if key == Qt.Key.Key_Up:
                ctrl.completion_highlight = (ctrl.completion_highlight - 1) % count
                self._update_completion_popup(); return True
            if key in (Qt.Key.Key_Tab, Qt.Key.Key_Return, Qt.Key.Key_Enter):
                self._accept_completion()
                return True
            if key == Qt.Key.Key_Escape:
                ctrl.close_completion(); self._update_completion_popup(); return True
        elif key == Qt.Key.Key_Escape:
            ctrl.close_completion(); self._update_completion_popup()
        if key in (Qt.Key.Key_Left, Qt.Key.Key_Right, Qt.Key.Key_Up, Qt.Key.Key_Down, Qt.Key.Key_Home, Qt.Key.Key_End):
            from PySide6.QtCore import QTimer
            QTimer.singleShot(0, self._refresh_completion_after_cursor)
        return False

    def _refresh_completion_after_cursor(self) -> None:
        ctrl = self.controller
        if ctrl.completion_enabled:
            self._refresh_completion()

    def _accept_completion(self) -> None:
        ctrl = self.controller
        update = ctrl.accept_completion()
        if update is not None:
            self._apply_update(update)

    def _on_completion_clicked(self, item: QListWidgetItem) -> None:
        index = item.data(0x0100)
        self.controller.completion_highlight = int(index)
        update = self.controller.accept_completion(index)
        self._apply_update(update)

    def _on_quick_clicked(self, item: QListWidgetItem) -> None:
        update = self.controller.insert_quick(int(item.data(0x0100)))
        self._apply_update(update)

    def _on_function_clicked(self, item: QListWidgetItem) -> None:
        preset = item.data(0x0100)
        update = self.controller.insert_function_preset(preset)
        self._apply_update(update)

    def _on_metadata_clicked(self, item: QListWidgetItem) -> None:
        query = item.data(0x0100)
        update = self.controller.insert_metadata_query(query)
        self._apply_update(update)

    def _on_dialect(self, _index: int) -> None:
        if self._syncing: return
        value = self.dialect_combo.currentData()
        if value and self.controller.switch_dialect(value):
            self._refresh_all()

    def _on_completion_toggle(self, checked: bool) -> None:
        if self._syncing: return
        self.controller.completion_enabled = bool(checked)

    def _on_adapt(self) -> None:
        update = self.controller.adapt_sql()
        if update is not None:
            self._apply_update(update)
        else:
            self._refresh_status()

    def _on_command(self) -> None:
        raw = self.command_edit.text().strip()
        self.command_edit.clear()
        if not raw:
            return
        result = self.controller.run_command(raw)
        if result.editor_update is not None:
            self._apply_update(result.editor_update)
        if result.action == "reference":
            self.right_tabs.setCurrentIndex(0)
        elif result.action == "metadata":
            self.right_tabs.setCurrentIndex(1)
        elif result.action == "help":
            self._show_help()
        self._refresh_all()

    def _refresh_functions(self, text: str | None = None) -> None:
        ctrl = self.controller
        query = self.function_search.text() if text is None else text
        self._function_presets = ctrl.filtered_functions(query)
        self.function_list.clear()
        for preset in self._function_presets:
            item = QListWidgetItem(f"{preset.name} · {preset.category}")
            item.setData(0x0100, preset)
            item.setToolTip(getattr(preset, "description", ""))
            self.function_list.addItem(item)
        self.function_title_label.setText(ctrl.function_title(query))

    def _on_waf_profile(self, _index: int) -> None:
        if self._syncing: return
        name = self.waf_combo.currentData()
        if name and self.controller.select_waf_profile(name):
            self._refresh_all()

    def _run_waf(self) -> None:
        profile = self.controller.waf_profile()
        ctrl = self.controller
        if profile is None:
            ctrl.waf_result_text = "未选择 WAF 配置"; self._refresh_all(); return
        try:
            from .waf import run_waf_rules
            result = run_waf_rules(profile, ctrl.text)
            ctrl.waf_result_text = str(result)
        except Exception:
            ctrl._refresh_waf_result() if hasattr(ctrl, "_refresh_waf_result") else None
            ctrl.waf_result_text = "\n".join(ctrl.waf_rule_labels()) if not ctrl.waf_result_text else ctrl.waf_result_text
        self._refresh_all()

    def copy_text(self) -> None:
        text = self.controller.text
        if not text:
            self.controller.set_feedback("当前没有可复制的 SQL 变体")
        elif self.controller.mark_copy_result(text, "SQL 变体")[0]:
            self._qapp.clipboard().setText(text)
        self._refresh_status()

    def _show_help(self) -> None:
        dialog = QDialog(self); dialog.setWindowTitle("sqli-tui 帮助"); dialog.resize(640, 420)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit(); box.setReadOnly(True)
        box.setPlainText("/db mysql|mssql|postgresql|oracle|sqlite 切换方言\n/adapt 自动改写不兼容语法\n/completion on|off 开关自动补全\n/reference 方言速查\n/metadata 注入知识\n/help 帮助\n\n字体缩放：Ctrl+= / Ctrl+- / Ctrl+0")
        layout.addWidget(box, 1)
        layout.addWidget(make_button("关闭", dialog.accept, primary=True))
        dialog.exec()

    # render
    def _refresh_status(self) -> None:
        ctrl = self.controller
        self.status_label.setText(ctrl.status_message())
        color = WARN if ctrl.issues else TEXT
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")

    def _refresh_after_edit(self) -> None:
        ctrl = self.controller
        prev = self.preview_box.toPlainText()
        if prev != ctrl.text:
            self.preview_box.setPlainText(ctrl.text)
        self.context_issue_label.setText(ctrl.context_issue_text())
        self._update_completion_popup()
        self.reference_box.setPlainText(ctrl.reference_text())
        self._refresh_status()

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            idx = self.dialect_combo.findData(ctrl.dialect.name)
            if idx >= 0: self.dialect_combo.setCurrentIndex(idx)
            self.completion_check.setChecked(bool(ctrl.completion_enabled))
            if self.editor.toPlainText() != ctrl.text:
                self.editor.setPlainText(ctrl.text)
            idx = self.waf_combo.findData(ctrl.waf_profile_name)
            if idx >= 0: self.waf_combo.setCurrentIndex(idx)
        finally:
            self._syncing = False
        self.preview_box.setPlainText(ctrl.text)
        self._refresh_functions()
        self.context_issue_label.setText(ctrl.context_issue_text())
        self.reference_box.setPlainText(ctrl.reference_text())
        self.meta_info_box.setPlainText(ctrl.metadata_queries_text() if hasattr(ctrl, "metadata_queries_text") else ctrl.reference_text())
        self.preset_box.setPlainText(ctrl.preset_status_text())
        self.waf_desc.setText(ctrl.waf_profile_description())
        self.waf_result.setPlainText(ctrl.waf_result_text)
        self._update_completion_popup()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


SqliTuiApp = SqliGuiApp
