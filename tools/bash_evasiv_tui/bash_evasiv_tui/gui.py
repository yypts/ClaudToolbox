"""Qt 6 (PySide6) desktop GUI for bash-evasiv-tui."""

from __future__ import annotations

from .qt_support import Qt

from typing import Any

from .qt_support import (
    ACCENT, BG, CARD, ERR, MUTED, OK, PANEL, TEXT, WARN,
    FontScale, QAbstractItemView, QCheckBox, QComboBox, QDialog, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QPlainTextEdit, QPushButton, QScrollArea, QSplitter, QTabWidget,
    QVBoxLayout, QWidget, clear_layout, ensure_qapp, fit_window, make_button,
)
from .constants import APP_TITLE, DEFAULT_LENGTH_LIMIT, SHELLS
from .controller import COPY_FEEDBACK_SECONDS, WorkbenchController, find_placeholder_span, first_placeholder_span
from .filters import FILTERS
from .registry import Registry
from .scope import scope_options


class CommandEdit(QPlainTextEdit):
    """Command editor with Tab/Shift+Tab placeholder navigation."""

    def __init__(self, on_change, on_jump) -> None:
        super().__init__()
        self._on_change = on_change
        self._on_jump = on_jump
        self.textChanged.connect(self._on_change)

    def keyPressEvent(self, event) -> None:
        from PySide6.QtCore import Qt
        if event.key() == Qt.Key.Key_Tab:
            self._on_jump(True); return
        if event.key() in (Qt.Key.Key_Backtab, Qt.Key.Key_Tab) and event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
            self._on_jump(False); return
        super().keyPressEvent(event)


class QuickRefDialog(QDialog):
    def __init__(self, master, registry: Registry) -> None:
        super().__init__(master)
        self.registry = registry
        self.setWindowTitle("技术速查")
        self.resize(900, 640)
        layout = QVBoxLayout(self)
        head = QHBoxLayout()
        title = QLabel("技术速查"); title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        head.addWidget(title)
        self.filter_entry = QLineEdit(); self.filter_entry.setPlaceholderText("筛选 id / 名称 / 原理 / 依赖…")
        self.filter_entry.textChanged.connect(self.refresh)
        head.addWidget(self.filter_entry, 1)
        head.addWidget(make_button("关闭 Esc", self.reject))
        layout.addLayout(head)
        self.textbox = QPlainTextEdit(); self.textbox.setReadOnly(True)
        layout.addWidget(self.textbox, 1)
        note = QLabel("Esc 关闭 · 仅限授权测试 · 本工具只生成文本，不执行命令、不访问网络")
        note.setStyleSheet(f"color: {MUTED};")
        layout.addWidget(note)
        self.refresh()

    def refresh(self) -> None:
        self.textbox.setPlainText(self.registry.quick_reference_text(self.filter_entry.text()))

    def keyPressEvent(self, event) -> None:
        from PySide6.QtCore import Qt
        if event.key() == Qt.Key.Key_Escape:
            self.reject(); return
        super().keyPressEvent(event)


class BashEvasivGuiApp(QMainWindow):
    def __init__(self, registry: Registry | None = None, *, user_extensions: bool = True) -> None:
        self._qapp = ensure_qapp("bash-evasiv-tui")
        super().__init__()
        self.registry = registry if registry is not None else Registry.load(user_extensions=user_extensions)
        self.controller = WorkbenchController(self.registry)
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._recompute_timer = None
        self._tech_checks: dict[str, QCheckBox] = {}
        self._filter_checks: dict[str, QCheckBox] = {}
        self._scope_combos: dict[str, QComboBox] = {}
        self.setWindowTitle(APP_TITLE)
        fit_window(self, 1480, 900)
        self._build_ui()
        self._bind_shortcuts()
        self.command_edit.setPlainText(self.controller.command)
        self._refresh_all()

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(320)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        shell_row = QHBoxLayout(); shell_row.addWidget(QLabel("Shell"))
        self.shell_combo = QComboBox(); self.shell_combo.addItems(SHELLS)
        self.shell_combo.currentTextChanged.connect(self._on_shell_changed)
        shell_row.addWidget(self.shell_combo, 1)
        ll.addLayout(shell_row)
        self.left_tabs = QTabWidget()

        tech_tab = QWidget(); tl = QVBoxLayout(tech_tab); tl.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        container = QWidget(); container_layout = QVBoxLayout(container); container_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        for letter, name, hint, items in self.registry.categories():
            header = QLabel(f"{letter} · {name} ({len(items)})")
            header.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
            container_layout.addWidget(header)
            hint_label = QLabel(hint); hint_label.setWordWrap(True); hint_label.setStyleSheet(f"color: {MUTED};")
            container_layout.addWidget(hint_label)
            for item in items:
                check = QCheckBox(item.name)
                check.setToolTip(item.description)
                check.toggled.connect(lambda checked, tid=item.id: self._on_tech_toggled(tid, checked))
                container_layout.addWidget(check)
                self._tech_checks[item.id] = check
        scroll.setWidget(container); tl.addWidget(scroll)
        self.left_tabs.addTab(tech_tab, "混淆技术")

        tpl_tab = QWidget(); tl2 = QVBoxLayout(tpl_tab); tl2.setContentsMargins(4, 4, 4, 4)
        hint = QLabel("点击骨架插入中间输入区；Tab/Shift+Tab 在 {占位符} 间跳转。")
        hint.setWordWrap(True); hint.setStyleSheet(f"color: {MUTED};"); tl2.addWidget(hint)
        self.template_list = QListWidget(); self.template_list.setUniformItemSizes(True)
        for category, templates in self.registry.templates_by_category.items():
            for template in templates:
                item = QListWidgetItem(f"[{category}] {template.command}")
                item.setData(0x0100, template.id)
                item.setToolTip(f"{template.name} — {template.description}")
                self.template_list.addItem(item)
        self.template_list.itemClicked.connect(self._on_template_clicked)
        tl2.addWidget(self.template_list, 1)
        self.left_tabs.addTab(tpl_tab, "命令模板")

        strat_tab = QWidget(); sl2 = QVBoxLayout(strat_tab); sl2.setContentsMargins(4, 4, 4, 4)
        hint2 = QLabel("单击策略按顺序替换当前技术链；应用后仍可逐项移除或追加。")
        hint2.setWordWrap(True); hint2.setStyleSheet(f"color: {MUTED};"); sl2.addWidget(hint2)
        self.strategy_list = QListWidget()
        for preset in self.registry.strategies:
            names = " → ".join(self.registry.get(step).name if self.registry.get(step) else step for step in preset.steps)
            item = QListWidgetItem(f"{preset.name}\n{names}\n适用：{preset.suitable_for}")
            item.setData(0x0100, preset.id)
            item.setToolTip(preset.description)
            self.strategy_list.addItem(item)
        self.strategy_list.itemClicked.connect(self._on_strategy_clicked)
        sl2.addWidget(self.strategy_list, 1)
        self.left_tabs.addTab(strat_tab, "策略预设")
        ll.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6)
        title = QLabel("原始命令 · 实时预览（Ctrl+R 立即重算 · Tab 跳占位符）")
        title.setStyleSheet(f"color: {MUTED};"); cl.addWidget(title)
        self.command_edit = CommandEdit(self._on_command_changed, self._jump_placeholder)
        self.command_edit.setMaximumHeight(130)
        cl.addWidget(self.command_edit)
        self.chain_title = QLabel("已应用技术链")
        self.chain_title.setStyleSheet(f"color: {MUTED};"); cl.addWidget(self.chain_title)
        self.chain_scroll = QScrollArea(); self.chain_scroll.setWidgetResizable(True); self.chain_scroll.setMaximumHeight(64)
        self.chain_container = QWidget(); self.chain_layout = QHBoxLayout(self.chain_container)
        self.chain_layout.setContentsMargins(0, 0, 0, 0); self.chain_layout.setSpacing(4)
        self.chain_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.chain_scroll.setWidget(self.chain_container); cl.addWidget(self.chain_scroll)
        self.center_tabs = QTabWidget()
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        self.center_tabs.addTab(self.preview_box, "最终预览")
        self.trace_box = QPlainTextEdit(); self.trace_box.setReadOnly(True)
        self.center_tabs.addTab(self.trace_box, "步骤轨迹")
        cl.addWidget(self.center_tabs, 1)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(320)
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        filter_tab = QWidget(); fl = QVBoxLayout(filter_tab); fl.setContentsMargins(4, 4, 4, 4)
        hint3 = QLabel("勾选目标约束后推荐会自动更新；可在「推荐 / 速查」页一键应用。")
        hint3.setWordWrap(True); hint3.setStyleSheet(f"color: {MUTED};"); fl.addWidget(hint3)
        fscroll = QScrollArea(); fscroll.setWidgetResizable(True)
        fcontainer = QWidget(); fcontainer_layout = QVBoxLayout(fcontainer); fcontainer_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        for item in FILTERS:
            check = QCheckBox(item.name)
            check.setToolTip(item.description)
            check.toggled.connect(lambda checked, fid=item.id: self._on_filter_toggled(fid, checked))
            fcontainer_layout.addWidget(check)
            self._filter_checks[item.id] = check
        fscroll.setWidget(fcontainer); fl.addWidget(fscroll, 1)
        scope_title = QLabel("生效范围（每条规则单独设置）")
        scope_title.setStyleSheet("font-weight: bold;"); fl.addWidget(scope_title)
        self.scope_scroll = QScrollArea(); self.scope_scroll.setWidgetResizable(True); self.scope_scroll.setMaximumHeight(170)
        self.scope_container = QWidget(); self.scope_layout = QVBoxLayout(self.scope_container)
        self.scope_layout.setContentsMargins(2, 2, 2, 2); self.scope_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.scope_scroll.setWidget(self.scope_container); fl.addWidget(self.scope_scroll)
        len_row = QHBoxLayout(); len_row.addWidget(QLabel("长度上限"))
        self.length_edit = QLineEdit(str(DEFAULT_LENGTH_LIMIT)); self.length_edit.setMaximumWidth(90)
        self.length_edit.editingFinished.connect(self._on_length_changed)
        len_row.addWidget(self.length_edit); len_row.addStretch(1)
        fl.addLayout(len_row)
        note = QLabel("length_limit 勾选后生效；低于上限的短技术会在推荐中优先。")
        note.setWordWrap(True); note.setStyleSheet(f"color: {MUTED};"); fl.addWidget(note)
        self.right_tabs.addTab(filter_tab, "过滤器假设")

        rec_tab = QWidget(); rtl = QVBoxLayout(rec_tab); rtl.setContentsMargins(4, 4, 4, 4)
        rec_head = QHBoxLayout()
        self.recommend_summary = QLabel("推荐"); self.recommend_summary.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        rec_head.addWidget(self.recommend_summary, 1)
        rec_head.addWidget(make_button("技术速查 F2", self._open_quickref))
        rtl.addLayout(rec_head)
        self.recommend_scroll = QScrollArea(); self.recommend_scroll.setWidgetResizable(True)
        self.recommend_container = QWidget(); self.recommend_layout = QVBoxLayout(self.recommend_container)
        self.recommend_layout.setAlignment(Qt.AlignmentFlag.AlignTop); self.recommend_layout.setSpacing(4)
        self.recommend_scroll.setWidget(self.recommend_container); rtl.addWidget(self.recommend_scroll, 1)
        self.recommend_more = QLabel(""); self.recommend_more.setWordWrap(True)
        self.recommend_more.setStyleSheet(f"color: {MUTED};"); rtl.addWidget(self.recommend_more)
        self.right_tabs.addTab(rec_tab, "推荐 / 速查")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([360, 680, 440])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+R", self.recompute_now),
            ("F2", self._open_quickref), ("Ctrl+Shift+C", self._copy_preview),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # events ---------------------------------------------------------------
    def _on_shell_changed(self, shell: str) -> None:
        if self._syncing:
            return
        if self.controller.set_shell(shell):
            self._refresh_all()

    def _on_tech_toggled(self, technique_id: str, checked: bool) -> None:
        if self._syncing:
            return
        if self.controller.toggle_technique(technique_id, checked):
            self._refresh_all()

    def _on_filter_toggled(self, filter_id: str, checked: bool) -> None:
        if self._syncing:
            return
        self.controller.toggle_filter(filter_id, checked)
        self._refresh_all()

    def _on_length_changed(self) -> None:
        if self.controller.set_length_limit(self.length_edit.text()):
            self._refresh_all()

    def _on_command_changed(self) -> None:
        from PySide6.QtCore import QTimer
        if self._syncing:
            return
        if self._recompute_timer is not None:
            self._recompute_timer.stop()
        self._recompute_timer = QTimer(self)
        self._recompute_timer.setSingleShot(True)
        self._recompute_timer.setInterval(120)
        self._recompute_timer.timeout.connect(self.recompute_now)
        self._recompute_timer.start()

    def recompute_now(self) -> None:
        self.controller.set_command(self.command_edit.toPlainText())
        self._refresh_all()

    def _jump_placeholder(self, forward: bool) -> None:
        cursor = self.command_edit.textCursor()
        text = self.command_edit.toPlainText()
        span = find_placeholder_span(text, cursor.selectionStart(), cursor.selectionEnd(), forward=forward)
        if span is None:
            return
        new_cursor = self.command_edit.textCursor()
        new_cursor.setPosition(span[0]); new_cursor.setPosition(span[1], new_cursor.MoveMode.KeepAnchor)
        self.command_edit.setTextCursor(new_cursor)
        self.command_edit.setFocus()

    def _on_template_clicked(self, item: QListWidgetItem) -> None:
        self.left_tabs.setCurrentIndex(0) if False else None
        tid = item.data(0x0100)
        if not tid:
            return
        command = self.controller.template_command(tid)
        if command is None:
            return
        self._syncing = True
        self.command_edit.setPlainText(command)
        self._syncing = False
        first = first_placeholder_span(command)
        if first is not None:
            cursor = self.command_edit.textCursor()
            cursor.setPosition(first[0]); cursor.setPosition(first[1], cursor.MoveMode.KeepAnchor)
            self.command_edit.setTextCursor(cursor)
        self.command_edit.setFocus()
        self.recompute_now()

    def _on_strategy_clicked(self, item: QListWidgetItem) -> None:
        sid = item.data(0x0100)
        if sid and self.controller.apply_strategy_by_id(sid) is not None:
            self._refresh_all()

    def _remove_chain_step(self, index: int) -> None:
        if self.controller.remove_chain_step(index) is not None:
            self._refresh_all()

    def _apply_recommendation(self, technique_id: str) -> None:
        if self.controller.apply_recommendation(technique_id):
            self._refresh_all()

    def _on_scope_changed(self, filter_id: str, index: int, combo: QComboBox) -> None:
        if self._syncing:
            return
        value = combo.itemData(index)
        if value and self.controller.apply_scope_option(filter_id, value):
            self._refresh_all()

    def _copy_preview(self) -> None:
        text = self.controller.preview_text
        if not text:
            self.controller.note_copy_empty(); self._refresh_status(); return
        self._qapp.clipboard().setText(text)
        self.controller.note_copy_success(text)
        self._refresh_status()

    def _open_quickref(self) -> None:
        QuickRefDialog(self, self.registry).exec()

    # render ---------------------------------------------------------------
    def _refresh_status(self) -> None:
        self.status_label.setText(self.controller.status_text())
        color = WARN if self.controller.has_status_warning() else TEXT
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")

    def _render_chain(self) -> None:
        clear_layout(self.chain_layout)
        views = self.controller.chain_views()
        self.chain_title.setText(f"已应用技术链（{len(views)} 步 · 点击标签移除并重算后续）")
        if not views:
            label = QLabel("尚未应用技术"); label.setStyleSheet(f"color: {MUTED};")
            self.chain_layout.addWidget(label); return
        for view in views:
            button = QPushButton(view.label)
            button.setToolTip(view.tooltip)
            if not view.ok or view.incompatible:
                button.setObjectName("danger")
            button.clicked.connect(lambda _c=False, i=view.index: self._remove_chain_step(i))
            self.chain_layout.addWidget(button)

    def _render_scopes(self) -> None:
        clear_layout(self.scope_layout)
        self._scope_combos = {}
        rows = self.controller.scope_rows()
        if not rows:
            label = QLabel("勾选过滤器后，可在此为每条规则单独设置命令片段与处理阶段。")
            label.setWordWrap(True); label.setStyleSheet(f"color: {MUTED};")
            self.scope_layout.addWidget(label); return
        options = scope_options()
        self._syncing = True
        try:
            for row in rows:
                label = QLabel(row.name); label.setStyleSheet(f"color: {MUTED};")
                self.scope_layout.addWidget(label)
                combo = QComboBox()
                for opt_label, opt_value in options:
                    combo.addItem(opt_label, opt_value)
                idx = combo.findData(row.option_value)
                if idx >= 0:
                    combo.setCurrentIndex(idx)
                combo.currentIndexChanged.connect(lambda i, fid=row.filter_id, c=combo: self._on_scope_changed(fid, i, c))
                self.scope_layout.addWidget(combo)
                self._scope_combos[row.filter_id] = combo
        finally:
            self._syncing = False

    def _render_recommendations(self) -> None:
        clear_layout(self.recommend_layout)
        self.recommend_summary.setText(self.controller.recommendation_summary())
        for slot, item in enumerate(self.controller.visible_recommendation_slots()):
            card = self.controller.recommendation_card(item)
            box = QFrame(); box.setObjectName("panel")
            bl = QVBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
            label = QLabel("\n".join(card.lines)); label.setWordWrap(True); label.setToolTip(card.tooltip)
            bl.addWidget(label)
            if card.applied:
                done = QLabel("已应用"); done.setStyleSheet(f"color: {OK};"); bl.addWidget(done)
            else:
                bl.addWidget(make_button("一键应用", lambda _c=False, tid=card.technique_id: self._apply_recommendation(tid)))
            self.recommend_layout.addWidget(box)
        self.recommend_more.setText(self.controller.recommendation_more_text())

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self._syncing = True
        try:
            idx = self.shell_combo.findText(ctrl.shell)
            if idx >= 0:
                self.shell_combo.setCurrentIndex(idx)
            for tid, check in self._tech_checks.items():
                check.setChecked(tid in ctrl.selected_techniques())
            for fid, check in self._filter_checks.items():
                check.setChecked(fid in ctrl.active_filters)
            if self.length_edit.text() != str(ctrl.length_limit):
                self.length_edit.setText(str(ctrl.length_limit))
        finally:
            self._syncing = False
        self.preview_box.setPlainText(ctrl.preview_text)
        self.trace_box.setPlainText(ctrl.trace_text())
        self._render_chain()
        self._render_scopes()
        self._render_recommendations()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


def main() -> None:
    BashEvasivGuiApp().mainloop()


__all__ = ["BashEvasivGuiApp", "QuickRefDialog", "BashEvasivApp", "main"]
BashEvasivApp = BashEvasivGuiApp


if __name__ == "__main__":
    main()
