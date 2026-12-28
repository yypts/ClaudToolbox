"""Qt 6 (PySide6) desktop GUI for algotrace-tui."""

from __future__ import annotations

from .qt_support import Qt

from pathlib import Path
from typing import Any

from .qt_support import (
    ACCENT, BG, CARD, ERR, MUTED, OK, PANEL, TEXT, WARN,
    FontScale, QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMainWindow, QPlainTextEdit, QPushButton, QSplitter, QTabWidget,
    QVBoxLayout, QWidget, clear_layout, ensure_qapp, fit_window, make_button,
)

from .controller import WorkbenchController
from .core.analysis import Analyzer
from .core.config import AppConfig

DIRECTION_TITLES = {
    "forward": "Python 正变换骨架",
    "inverse": "Python 逆运算骨架",
    "solve": "简单情形解法骨架",
}


class CodePanel(QWidget):
    def __init__(self, parent, direction: str, on_copy) -> None:
        super().__init__(parent)
        self.direction = direction
        self._on_copy = on_copy
        layout = QVBoxLayout(self)
        layout.setContentsMargins(4, 4, 4, 4)
        head = QHBoxLayout()
        title = QLabel(DIRECTION_TITLES[direction])
        title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        head.addWidget(title, 1)
        self.copy_button = make_button("复制代码", lambda: self._on_copy(direction))
        head.addWidget(self.copy_button)
        layout.addLayout(head)
        self.meta_label = QLabel("等待分析…")
        self.meta_label.setStyleSheet(f"color: {MUTED};")
        self.meta_label.setWordWrap(True)
        layout.addWidget(self.meta_label)
        self.textbox = QPlainTextEdit()
        self.textbox.setReadOnly(True)
        layout.addWidget(self.textbox, 1)

    def set_content(self, code: str, summary: str, *, enabled: bool = True) -> None:
        self.textbox.setPlainText(code)
        self.meta_label.setText(summary)
        self.copy_button.setEnabled(enabled)

    def current_code(self) -> str:
        return self.textbox.toPlainText()


class AlgoTraceGuiApp(QMainWindow):
    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        analyzer: Analyzer | None = None,
        config: AppConfig | None = None,
    ) -> None:
        self._qapp = ensure_qapp("algotrace-tui")
        super().__init__()
        self.controller = WorkbenchController(binary_path, analyzer=analyzer, config=config)
        self._font = FontScale(self._qapp, self)
        self.setWindowTitle("algotrace-tui")
        fit_window(self, 1560, 920)
        self._build_ui()
        self._bind_shortcuts()
        self.path_entry.setText(self.controller.binary_path)
        self._refresh_all()
        if self.controller.binary_path:
            self.analyze_path(self.controller.binary_path)

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(8, 6, 8, 8)
        outer.setSpacing(6)

        # top bar
        top = QFrame(); top.setObjectName("panel")
        top_layout = QVBoxLayout(top)
        top_layout.setContentsMargins(8, 6, 8, 6)
        row = QHBoxLayout()
        brand = QLabel("algotrace-tui")
        brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        row.addWidget(brand)
        self.path_entry = QLineEdit()
        self.path_entry.setPlaceholderText("目标二进制路径（ELF / PE / Mach-O）· Enter 分析 · Ctrl+L 聚焦")
        self.path_entry.returnPressed.connect(lambda: self.analyze_path(self.path_entry.text()))
        row.addWidget(self.path_entry, 1)
        row.addWidget(make_button("分析", lambda: self.analyze_path(self.path_entry.text()), primary=True))
        row.addWidget(make_button("重算 F5", self.reanalyze))
        self.algo_label = QLabel("算法: —")
        self.algo_label.setStyleSheet(f"color: {WARN}; font-weight: bold;")
        row.addWidget(self.algo_label)
        top_layout.addLayout(row)
        self.top_info = QLabel("未加载目标 · 三栏工作台已就绪")
        self.top_info.setStyleSheet(f"color: {MUTED};")
        self.top_info.setWordWrap(True)
        top_layout.addWidget(self.top_info)
        outer.addWidget(top)

        splitter = QSplitter()
        splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel")
        left_layout = QVBoxLayout(left); left_layout.setContentsMargins(6, 6, 6, 6)
        left.setMinimumWidth(250)
        self.left_tabs = QTabWidget()
        self.input_list = self._make_list()
        self.compare_list = self._make_list()
        self.const_list = self._make_list()
        self.algorithm_list = self._make_list()
        for widget, title in (
            (self.input_list, "输入点"), (self.compare_list, "比较点"),
            (self.const_list, "常量表"), (self.algorithm_list, "算法"),
        ):
            self.left_tabs.addTab(widget, title)
        left_layout.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        center_layout = QVBoxLayout(center); center_layout.setContentsMargins(6, 6, 6, 6)
        self.center_tabs = QTabWidget()
        self.chain_list = self._make_list()
        self.center_tabs.addTab(self.chain_list, "变换链")

        disasm_tab = QWidget(); disasm_layout = QVBoxLayout(disasm_tab); disasm_layout.setContentsMargins(4, 4, 4, 4)
        self.disasm_info = QLabel("反汇编：等待分析")
        self.disasm_info.setStyleSheet(f"color: {ACCENT};")
        self.disasm_info.setWordWrap(True)
        disasm_layout.addWidget(self.disasm_info)
        self.disasm_text = QPlainTextEdit(); self.disasm_text.setReadOnly(True)
        disasm_layout.addWidget(self.disasm_text, 1)
        self.center_tabs.addTab(disasm_tab, "反汇编")

        const_tab = QWidget(); const_layout = QVBoxLayout(const_tab); const_layout.setContentsMargins(4, 4, 4, 4)
        self.const_info = QLabel("常量表视图：选择左侧“常量表”中的一行")
        self.const_info.setStyleSheet(f"color: {ACCENT};")
        self.const_info.setWordWrap(True)
        const_layout.addWidget(self.const_info)
        self.const_text = QPlainTextEdit(); self.const_text.setReadOnly(True)
        const_layout.addWidget(self.const_text, 1)
        self.center_tabs.addTab(const_tab, "常量表视图")
        center_layout.addWidget(self.center_tabs)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel")
        right_layout = QVBoxLayout(right); right_layout.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        self.code_panels: dict[str, CodePanel] = {}
        for direction, title in (("forward", "正变换"), ("inverse", "逆运算"), ("solve", "解法")):
            panel = CodePanel(self, direction, self._copy_direction)
            self.code_panels[direction] = panel
            self.right_tabs.addTab(panel, title)
        self.log_text = QPlainTextEdit(); self.log_text.setReadOnly(True)
        self.right_tabs.addTab(self.log_text, "日志/限制")
        right_layout.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([280, 620, 460])

        self.status_label = QLabel("就绪")
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 4px 8px;")
        outer.addWidget(self.status_label)

    def _make_list(self) -> QListWidget:
        widget = QListWidget()
        widget.setUniformItemSizes(True)
        widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        return widget

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close),
            ("F5", self.reanalyze),
            ("Ctrl+L", self._focus_path),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    def _focus_path(self) -> None:
        self.path_entry.setFocus()
        self.path_entry.selectAll()

    # ------------------------------------------------------------- actions
    def analyze_path(self, path: str, *, force: bool = False) -> None:
        if not str(path).strip().strip('"'):
            self.controller.feedback = "请输入目标二进制路径"
            self._refresh_all()
            return
        ok = self.controller.analyze_path(path, force=force)
        if not ok:
            self.controller.show_empty(self.controller.feedback)
        if self.controller.binary_path and self.path_entry.text() != self.controller.binary_path:
            self.path_entry.setText(self.controller.binary_path)
        self._refresh_all()

    def reanalyze(self) -> None:
        if self.controller.binary_path:
            self.analyze_path(self.controller.binary_path, force=True)
        else:
            self._focus_path()
            self.controller.feedback = "请输入目标二进制路径"
            self._refresh_all()

    def _copy_direction(self, direction: str) -> None:
        panel = self.code_panels.get(direction)
        if panel is None:
            return
        text = panel.current_code()
        self._qapp.clipboard().setText(text)
        self.controller.copy_feedback(direction, text, True)
        self._refresh_status()

    def _fill_list(self, widget: QListWidget, items: list[tuple[str, str]], callback, selected: str | None = None) -> None:
        widget.blockSignals(True)
        widget.clear()
        for item_id, label in items:
            item = QListWidgetItem(label)
            item.setData(0x0100, item_id)
            widget.addItem(item)
            if item_id == selected:
                widget.setCurrentItem(item)
        widget.blockSignals(False)

    def _selected_id(self, widget: QListWidget) -> str | None:
        item = widget.currentItem()
        return item.data(0x0100) if item is not None else None

    def _on_select_input(self) -> None:
        pid = self._selected_id(self.input_list)
        if pid and self.controller.select_input_point(pid):
            self.center_tabs.setCurrentIndex(1)
            self._refresh_all()

    def _on_select_compare(self) -> None:
        pid = self._selected_id(self.compare_list)
        if pid and self.controller.select_compare_point(pid):
            self.center_tabs.setCurrentIndex(1)
            self._refresh_all()

    def _on_select_const(self) -> None:
        tid = self._selected_id(self.const_list)
        if tid and self.controller.select_table(tid):
            self.center_tabs.setCurrentIndex(2)
            self._refresh_all()

    def _on_select_algorithm(self) -> None:
        name = self._selected_id(self.algorithm_list)
        if name:
            self.controller.select_algorithm(name)
            self._refresh_all()

    def _on_chain_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(0x0101)
        if not isinstance(data, tuple) or len(data) < 3:
            return
        kind, chain_id, item_id = data
        if kind == "chain":
            self.controller.select_chain(chain_id)
        elif kind == "step":
            self.controller.select_step(item_id)
            self.center_tabs.setCurrentIndex(1)
        elif kind == "input":
            if self.controller.result is None:
                return
            point = self.controller.result.input_by_id(item_id)
            if point is not None:
                self.controller.selected_input_id = point.id
                self.controller.feedback = f"输入点 {point.id} · {point.target_buffer}"
                self.center_tabs.setCurrentIndex(1)
        elif kind == "compare":
            if self.controller.result is None:
                return
            point = self.controller.result.compare_by_id(item_id)
            if point is not None:
                self.controller.selected_compare_id = point.id
                self.controller.feedback = f"比较点 {point.id} · {point.kind} @ 0x{point.address:x}"
                self.center_tabs.setCurrentIndex(1)
        self._refresh_all()

    # -------------------------------------------------------------- render
    def _refresh_status(self) -> None:
        self.status_label.setText(self.controller.status_text())

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self.setWindowTitle("algotrace-tui")
        self.algo_label.setText(ctrl.algorithm_label())
        self.top_info.setText(ctrl.top_placeholder_text())
        self.top_info.setStyleSheet(f"color: {MUTED if ctrl.result is not None else WARN};")
        self._fill_list(self.input_list, ctrl.input_labels(), self._on_select_input, ctrl.selected_input_id)
        self._fill_list(self.compare_list, ctrl.compare_labels(), self._on_select_compare, ctrl.selected_compare_id)
        self._fill_list(self.const_list, ctrl.const_labels(), self._on_select_const, ctrl.selected_table_id)
        self._fill_list(self.algorithm_list, ctrl.algorithm_labels(), self._on_select_algorithm, ctrl.selected_algorithm)
        try:
            self.input_list.currentItemChanged.disconnect()
            self.compare_list.currentItemChanged.disconnect()
            self.const_list.currentItemChanged.disconnect()
            self.algorithm_list.currentItemChanged.disconnect()
        except Exception:
            pass
        self.input_list.currentItemChanged.connect(lambda _c, _p: None)
        # single-click selection like lists
        self.input_list.itemClicked.connect(lambda _i: self._on_select_input())
        self.compare_list.itemClicked.connect(lambda _i: self._on_select_compare())
        self.const_list.itemClicked.connect(lambda _i: self._on_select_const())
        self.algorithm_list.itemClicked.connect(lambda _i: self._on_select_algorithm())

        # chain list
        self.chain_list.blockSignals(True)
        self.chain_list.clear()
        current_kind, current_chain, current_item = None, ctrl.selected_chain_id, ctrl.selected_step_id
        if ctrl.selected_input_id and not ctrl.selected_step_id:
            current_kind = "input"
        if ctrl.selected_compare_id and not ctrl.selected_step_id:
            current_kind = "compare"
        for kind, chain_id, item_id, label in ctrl.chain_items():
            if kind == "empty":
                item = QListWidgetItem("  " + label)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
                self.chain_list.addItem(item)
                continue
            item = QListWidgetItem(label)
            item.setData(0x0101, (kind, chain_id, item_id))
            self.chain_list.addItem(item)
            selected = (
                (kind == "chain" and item_id == current_chain and not ctrl.selected_step_id)
                or (kind == "step" and item_id == ctrl.selected_step_id)
                or (kind == "input" and item_id == ctrl.selected_input_id and current_kind == "input")
                or (kind == "compare" and item_id == ctrl.selected_compare_id)
            )
            if selected:
                self.chain_list.setCurrentItem(item)
        self.chain_list.blockSignals(False)
        try:
            self.chain_list.itemClicked.disconnect()
        except Exception:
            pass
        self.chain_list.itemClicked.connect(self._on_chain_clicked)

        info, lines = ctrl.current_disasm()
        self.disasm_info.setText(info)
        self.disasm_text.setPlainText("\n".join(lines))
        header, body = ctrl.const_view()
        self.const_info.setText(header)
        self.const_text.setPlainText(body)
        for direction, payload in ctrl.code_panels().items():
            panel = self.code_panels.get(direction)
            if panel is not None:
                panel.set_content(payload["code"], payload["summary"], enabled=payload["enabled"])
        self.log_text.setPlainText(ctrl.log_text())
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show()
        self._qapp.exec()

    run = mainloop


AlgoTraceApp = AlgoTraceGuiApp
