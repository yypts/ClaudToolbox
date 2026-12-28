"""Qt 6 (PySide6) desktop GUI for audit-tui."""

from __future__ import annotations

from .qt_support import Qt

import queue
import threading
from pathlib import Path

from .qt_support import (
    ACCENT, BG, CARD, ERR, MUTED, OK, PANEL, TEXT, WARN,
    FontScale, QAbstractItemView, QCheckBox, QComboBox, QDialog, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QPlainTextEdit, QPushButton, QSplitter, QTabWidget, QVBoxLayout, QWidget,
    ensure_qapp, fit_window, make_button,
)
from .controller import AuditController, CALLGRAPH_CAPTION, HELP_TEXT, PATH_TREE_CAPTION
from .core.config import Config


class AuditGuiApp(QMainWindow):
    def __init__(
        self,
        project_path: str | Path | None = None,
        config: Config | None = None,
        mode: str | None = None,
    ) -> None:
        self._qapp = ensure_qapp("audit-tui")
        super().__init__()
        self.controller = AuditController(project_path, config=config, mode=mode)
        self._font = FontScale(self._qapp, self)
        self._scan_thread: threading.Thread | None = None
        self._scan_token = 0
        self._syncing = False
        self.setWindowTitle("audit-tui")
        fit_window(self, 1560, 920)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_all()
        if self.controller._initial_path:
            self._start_scan(self.controller._initial_path, self.controller.mode_override)

    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)

        top = QFrame(); top.setObjectName("panel")
        tl = QVBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6); tl.setSpacing(4)
        r0 = QHBoxLayout()
        brand = QLabel("audit-tui")
        brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        r0.addWidget(brand)
        self.project_label = QLabel("尚未打开项目")
        r0.addWidget(self.project_label, 1)
        tag = QLabel("仅授权审计 · 完全离线 · 不执行目标代码"); tag.setStyleSheet(f"color: {MUTED};")
        r0.addWidget(tag)
        tl.addLayout(r0)
        r1 = QHBoxLayout()
        self.mode_badge = QLabel("解析模式：检测中"); self.mode_badge.setStyleSheet("font-weight: bold;")
        r1.addWidget(self.mode_badge)
        self.stats_label = QLabel("使用 /open <目录> 打开项目"); self.stats_label.setStyleSheet(f"color: {MUTED};")
        r1.addWidget(self.stats_label, 1)
        tl.addLayout(r1)
        r2 = QHBoxLayout()
        prompt = QLabel("›"); prompt.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        r2.addWidget(prompt)
        self.command_entry = QLineEdit()
        self.command_entry.setPlaceholderText("/open <path>  ·  /mode auto|treesitter|fallback  ·  /refresh  ·  /rules 文字  ·  /help")
        self.command_entry.returnPressed.connect(self._on_command_submit)
        r2.addWidget(self.command_entry, 1)
        r2.addWidget(make_button("复制摘要 Ctrl+C", self.copy_path_summary))
        r2.addWidget(make_button("帮助 F1", self.show_help))
        tl.addLayout(r2)
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(300)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        self.left_tabs = QTabWidget()

        project_tab = QWidget(); pl = QVBoxLayout(project_tab); pl.setContentsMargins(4, 4, 4, 4)
        self.project_list = self._make_list(); pl.addWidget(self.project_list)
        self.project_list.itemClicked.connect(self._on_project_clicked)
        self.left_tabs.addTab(project_tab, "项目")

        entry_tab = QWidget(); el = QVBoxLayout(entry_tab); el.setContentsMargins(4, 4, 4, 4)
        filt_row = QHBoxLayout()
        self.entry_kind_combo = QComboBox(); self.entry_framework_combo = QComboBox()
        self.entry_confidence_combo = QComboBox()
        for combo, key in (
            (self.entry_kind_combo, "kind"),
            (self.entry_framework_combo, "framework"),
            (self.entry_confidence_combo, "confidence"),
        ):
            combo.currentIndexChanged.connect(lambda _i, k=key, c=combo: self._on_filter("entry", k, c))
            filt_row.addWidget(combo)
        el.addLayout(filt_row)
        self.entry_list = self._make_list(); el.addWidget(self.entry_list, 1)
        self.entry_list.itemClicked.connect(self._on_entry_clicked)
        self.left_tabs.addTab(entry_tab, "入口")

        entry_tree_tab = QWidget(); etl = QVBoxLayout(entry_tree_tab); etl.setContentsMargins(4, 4, 4, 4)
        self.entry_tree_list = self._make_list(); etl.addWidget(self.entry_tree_list)
        self.entry_tree_list.itemClicked.connect(self._on_entry_clicked)
        self.left_tabs.addTab(entry_tree_tab, "入口树")

        sink_tab = QWidget(); skl = QVBoxLayout(sink_tab); skl.setContentsMargins(4, 4, 4, 4)
        sfilt = QHBoxLayout()
        self.sink_category_combo = QComboBox(); self.sink_severity_combo = QComboBox()
        for combo, key in ((self.sink_category_combo, "category"), (self.sink_severity_combo, "severity")):
            combo.currentIndexChanged.connect(lambda _i, k=key, c=combo: self._on_filter("sink", k, c))
            sfilt.addWidget(combo)
        skl.addLayout(sfilt)
        self.sink_list = self._make_list(); skl.addWidget(self.sink_list, 1)
        self.sink_list.itemClicked.connect(self._on_sink_clicked)
        self.left_tabs.addTab(sink_tab, "Sink")

        paths_tab = QWidget(); ptl = QVBoxLayout(paths_tab); ptl.setContentsMargins(4, 4, 4, 4)
        self.paths_list = self._make_list(); ptl.addWidget(self.paths_list)
        self.paths_list.itemClicked.connect(self._on_path_clicked)
        self.left_tabs.addTab(paths_tab, "路径")
        ll.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6)
        self.center_tabs = QTabWidget()

        cg_tab = QWidget(); cgl = QVBoxLayout(cg_tab); cgl.setContentsMargins(4, 4, 4, 4)
        self.callgraph_caption = QLabel(CALLGRAPH_CAPTION); self.callgraph_caption.setStyleSheet(f"color: {MUTED};")
        self.callgraph_caption.setWordWrap(True); cgl.addWidget(self.callgraph_caption)
        self.callgraph_list = self._make_list(); cgl.addWidget(self.callgraph_list, 1)
        self.callgraph_list.itemClicked.connect(self._on_callgraph_clicked)
        self.center_tabs.addTab(cg_tab, "调用图")

        path_tab = QWidget(); ptl2 = QVBoxLayout(path_tab); ptl2.setContentsMargins(4, 4, 4, 4)
        self.path_tree_caption = QLabel(PATH_TREE_CAPTION); self.path_tree_caption.setStyleSheet(f"color: {MUTED};")
        ptl2.addWidget(self.path_tree_caption)
        self.path_tree_list = self._make_list(); ptl2.addWidget(self.path_tree_list, 1)
        self.path_tree_list.itemClicked.connect(self._on_path_tree_clicked)
        self.cf_caption = QLabel("控制流摘要（分支可达性未分析）"); self.cf_caption.setStyleSheet(f"color: {MUTED};")
        ptl2.addWidget(self.cf_caption)
        self.control_flow_text = QPlainTextEdit(); self.control_flow_text.setReadOnly(True)
        self.control_flow_text.setMaximumHeight(170)
        ptl2.addWidget(self.control_flow_text)
        self.center_tabs.addTab(path_tab, "路径图")

        source_tab = QWidget(); src_l = QVBoxLayout(source_tab); src_l.setContentsMargins(4, 4, 4, 4)
        self.source_header = QLabel("源码视图：选中项目文件、函数、入口或路径后显示。")
        self.source_header.setWordWrap(True); self.source_header.setStyleSheet(f"color: {MUTED};")
        src_l.addWidget(self.source_header)
        self.source_text = QPlainTextEdit(); self.source_text.setReadOnly(True)
        src_l.addWidget(self.source_text, 1)
        self.center_tabs.addTab(source_tab, "源码视图")
        cl.addWidget(self.center_tabs)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel")
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        self.details_text = QPlainTextEdit(); self.details_text.setReadOnly(True)
        self.right_tabs.addTab(self.details_text, "路径详情")
        unresolved_tab = QWidget(); ul = QVBoxLayout(unresolved_tab); ul.setContentsMargins(4, 4, 4, 4)
        self.unresolved_list = self._make_list(); ul.addWidget(self.unresolved_list)
        self.unresolved_list.itemClicked.connect(self._on_unresolved_clicked)
        self.right_tabs.addTab(unresolved_tab, "未解析")
        self.quick_text = QPlainTextEdit(); self.quick_text.setReadOnly(True)
        self.right_tabs.addTab(self.quick_text, "快速视图")
        rules_tab = QWidget(); rtl = QVBoxLayout(rules_tab); rtl.setContentsMargins(4, 4, 4, 4)
        self.rules_search = QLineEdit(); self.rules_search.setPlaceholderText("搜索规则 ID / 类别 / 语言 / 模式…")
        self.rules_search.textChanged.connect(self._on_rules_search)
        rtl.addWidget(self.rules_search)
        self.rules_list = self._make_list(); rtl.addWidget(self.rules_list, 1)
        self.rules_list.itemClicked.connect(self._on_rule_clicked)
        self.rule_detail = QLabel("选中一行查看规则详情。")
        self.rule_detail.setWordWrap(True); self.rule_detail.setStyleSheet(f"color: {MUTED};")
        rtl.addWidget(self.rule_detail)
        self.right_tabs.addTab(rules_tab, "规则速查")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([320, 720, 500])

        self.status_label = QLabel(""); self.status_label.setStyleSheet(f"background: {CARD}; padding: 4px 8px;")
        outer.addWidget(self.status_label)

    def _make_list(self) -> QListWidget:
        widget = QListWidget(); widget.setUniformItemSizes(True)
        widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        return widget

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+R", self.refresh_project),
            ("Ctrl+F", self._focus_search), ("F1", self.show_help),
            ("Ctrl+C", self._on_ctrl_c),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    def _focus_search(self) -> None:
        self.command_entry.setFocus(); self.command_entry.selectAll()

    def _on_ctrl_c(self) -> None:
        widget = self._qapp.focusWidget()
        if isinstance(widget, (QLineEdit, QPlainTextEdit, QTextEdit if False else QPlainTextEdit)):
            widget.copy(); return
        if isinstance(widget, QPlainTextEdit):
            widget.copy(); return
        self.copy_path_summary()

    # scan -----------------------------------------------------------------
    def _start_scan(self, path_value: str, mode_override: str | None = None) -> None:
        path = Path(str(path_value).strip().strip('"').strip("'")).expanduser()
        try:
            if not path.exists():
                raise FileNotFoundError(f"路径不存在: {path}")
            if not path.is_dir():
                raise NotADirectoryError(f"不是目录: {path}")
        except OSError as exc:
            self.controller.last_error = str(exc)[:200]
            self.controller.progress_text = "失败"
            self._refresh_all()
            return
        self._scan_token += 1
        token = self._scan_token
        ctrl = self.controller
        ctrl.scan_in_progress = True
        ctrl.progress_text = "扫描中…"
        ctrl.status_node = "扫描中"
        ctrl.project = None
        ctrl.registry = None
        ctrl._clear_project_views()
        ctrl._set_mode_badge("解析模式：检测中…", "mode-pending")
        self._refresh_all()

        def worker() -> None:
            ctrl.scan(str(path), mode_override)

        self._scan_thread = threading.Thread(target=worker, daemon=True)
        self._scan_thread.start()
        from PySide6.QtCore import QTimer
        QTimer.singleShot(100, lambda: self._poll_scan(token))

    def _poll_scan(self, token: int) -> None:
        from PySide6.QtCore import QTimer
        if token != self._scan_token:
            return
        if self._scan_thread is not None and self._scan_thread.is_alive():
            self._refresh_status()
            QTimer.singleShot(100, lambda: self._poll_scan(token))
            return
        self._refresh_all()

    def refresh_project(self) -> None:
        if self.controller.current_root:
            self._start_scan(self.controller.current_root, self.controller.mode_override)
        else:
            self.controller.set_copy_feedback("尚未打开项目")
            self._refresh_status()

    # commands -------------------------------------------------------------
    def _on_command_submit(self) -> None:
        command = self.command_entry.text().strip()
        self.command_entry.clear()
        if command:
            self.handle_command(command)

    def handle_command(self, command: str) -> None:
        stripped = command.strip()
        if not stripped:
            return
        name, _space, rest = stripped.partition(" ")
        rest = rest.strip(); lowered = name.lower()
        if lowered == "/open" or not stripped.startswith("/"):
            path_value = stripped if not stripped.startswith("/") else rest
            path_value = path_value.strip().strip('"')
            if not path_value:
                self._command_error("用法：/open <项目目录>"); return
            self._start_scan(path_value, self.controller.mode_override); return
        if lowered == "/mode":
            mode = rest.lower()
            if mode not in {"auto", "treesitter", "fallback"}:
                self._command_error("用法：/mode auto|treesitter|fallback"); return
            self.controller.mode_override = mode
            if self.controller.current_root and self.controller.project is not None:
                self._start_scan(self.controller.current_root, mode)
            else:
                self.controller.set_idle_mode_badge(); self.controller.progress_text = "就绪"
                self._refresh_all()
            return
        if lowered == "/refresh":
            if self.controller.current_root:
                self._start_scan(self.controller.current_root, self.controller.mode_override)
            else:
                self._command_error("尚未打开项目")
            return
        if lowered == "/copy":
            self.copy_path_summary(); return
        if lowered == "/rules":
            self.right_tabs.setCurrentIndex(3)
            self.rules_search.setText(rest); self._refresh_rules(rest); self.rules_search.setFocus(); return
        if lowered == "/help":
            self.show_help(); return
        if lowered in {"/quit", "/q"}:
            self.close(); return
        self._command_error(f"未知命令：{name} · 输入 /help 查看帮助")

    def _command_error(self, message: str) -> None:
        self.controller.progress_text = message[:60]
        self._refresh_status()

    def copy_path_summary(self) -> None:
        summary = self.controller.path_summary_text()
        if not summary:
            self._refresh_status(); return
        self._qapp.clipboard().setText(summary)
        self.controller.set_copy_feedback(f"已复制 {self.controller.current_path_id or '路径'}")
        self._refresh_status()

    def show_help(self) -> None:
        dialog = QDialog(self); dialog.setWindowTitle("audit-tui 命令"); dialog.resize(620, 460)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit(); box.setReadOnly(True); box.setPlainText(HELP_TEXT)
        layout.addWidget(box, 1)
        layout.addWidget(make_button("关闭", dialog.accept, primary=True))
        dialog.exec()

    # selection ------------------------------------------------------------
    def _selected_id(self, widget: QListWidget) -> str | None:
        item = widget.currentItem()
        return item.data(0x0100) if item is not None else None

    def _on_filter(self, which: str, key: str, combo: QComboBox) -> None:
        if self._syncing:
            return
        value = combo.currentData() or "all"
        if which == "entry":
            self.controller.entry_filters[key] = value
        else:
            self.controller.sink_filters[key] = value
        self._refresh_all()

    def _on_project_clicked(self) -> None:
        item = self.project_list.currentItem()
        if item is None:
            return
        data = item.data(0x0101)
        if not isinstance(data, tuple):
            return
        kind, file, function_id, line = data
        ctrl = self.controller
        if kind == "function" and function_id and ctrl.project is not None:
            fn = ctrl.project.functions.get(function_id)
            if fn is not None:
                line = fn.line_start
        if ctrl.load_source(file, line, context="项目文件"):
            ctrl.status_node = f"文件 {file}"
            self.center_tabs.setCurrentIndex(2)
            self._refresh_all()

    def _on_entry_clicked(self) -> None:
        eid = self._selected_id(self.entry_list) or self._selected_id(self.entry_tree_list)
        ctrl = self.controller
        if not eid or ctrl.project is None:
            return
        entry = next((e for e in ctrl.project.entries if e.id == eid), None)
        if entry is None:
            return
        ctrl.select_entry(entry)
        self.center_tabs.setCurrentIndex(0)
        self._refresh_all()

    def _on_sink_clicked(self) -> None:
        sid = self._selected_id(self.sink_list)
        ctrl = self.controller
        if not sid or ctrl.project is None:
            return
        sink = next((s for s in ctrl.project.sinks if s.id == sid), None)
        if sink is None:
            return
        ctrl.select_sink(sink)
        self.center_tabs.setCurrentIndex(0)
        self._refresh_all()

    def _on_path_clicked(self) -> None:
        pid = self._selected_id(self.paths_list)
        ctrl = self.controller
        if not pid or ctrl.project is None:
            return
        path = ctrl.project.path_by_id(pid)
        if path is None:
            return
        ctrl.select_path(path)
        self.center_tabs.setCurrentIndex(1)
        self.right_tabs.setCurrentIndex(0)
        self._refresh_all()

    def _on_callgraph_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(0x0101)
        if data is None:
            return
        if self.controller.open_call_node(data) or True:
            self.center_tabs.setCurrentIndex(2)
            self._refresh_all()

    def _on_path_tree_clicked(self, item: QListWidgetItem) -> None:
        data = item.data(0x0101)
        if data is None:
            return
        self.controller.open_call_node(data, from_path=True)
        self.center_tabs.setCurrentIndex(2)
        self._refresh_all()

    def _on_unresolved_clicked(self) -> None:
        cid = self._selected_id(self.unresolved_list)
        ctrl = self.controller
        if not cid or ctrl.project is None:
            return
        call = next((c for c in ctrl.project.unresolved_calls if c.id == cid), None)
        if call is None:
            return
        ctrl.load_source(call.file, call.line, context=f"未解析调用 {call.callee_name}")
        ctrl.status_node = f"未解析 {call.callee_name}"
        self.center_tabs.setCurrentIndex(2)
        self._refresh_all()

    def _on_rules_search(self, text: str) -> None:
        if self._syncing:
            return
        self._refresh_rules(text)

    def _refresh_rules(self, query: str | None = None) -> None:
        ctrl = self.controller
        labels = ctrl.rules_labels(query)
        self._fill_list(self.rules_list, labels, None)
        self.rule_detail.setText(ctrl.rule_detail_text)

    def _on_rule_clicked(self) -> None:
        idx = self._selected_id(self.rules_list)
        if idx is not None:
            self.rule_detail.setText(self.controller.rule_detail(idx))

    # render ---------------------------------------------------------------
    def _fill_list(self, widget: QListWidget, items: list[tuple[str, str]], selected: str | None) -> None:
        widget.blockSignals(True)
        widget.clear()
        for item_id, label in items:
            item = QListWidgetItem(label)
            item.setData(0x0100, item_id)
            widget.addItem(item)
            if item_id == selected:
                widget.setCurrentItem(item)
        widget.blockSignals(False)

    def _fill_tree_list(self, widget: QListWidget, rows, selected) -> None:
        widget.blockSignals(True)
        widget.clear()
        for row in rows:
            item = QListWidgetItem(row[1])
            item.setData(0x0100, row[0])
            widget.addItem(item)
            if selected is not None and row[1] == selected:
                widget.setCurrentItem(item)
        widget.blockSignals(False)

    def _refresh_details(self) -> None:
        ctrl = self.controller
        self.details_text.setPlainText(ctrl.path_details_text)

    def _refresh_status(self) -> None:
        self.status_label.setText(self.controller.status_text())

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self.project_label.setText(ctrl.project_name_text())
        self.mode_badge.setText(ctrl.mode_badge_text)
        self.stats_label.setText(ctrl.stats_text())
        self.project_list.clear()
        for kind, file, function_id, line, label in ctrl.project_tree_rows():
            item = QListWidgetItem(label)
            item.setData(0x0101, (kind, file, function_id, line))
            self.project_list.addItem(item)
        # filters
        self._syncing = True
        try:
            entry_opts = ctrl.entry_filter_options()
            for combo, key in (
                (self.entry_kind_combo, "kind"),
                (self.entry_framework_combo, "framework"),
                (self.entry_confidence_combo, "confidence"),
            ):
                combo.clear()
                for value in entry_opts[key]:
                    combo.addItem("全部" if value == "all" else value, value)
                idx = combo.findData(ctrl.entry_filters[key])
                combo.setCurrentIndex(max(0, idx))
            sink_opts = ctrl.sink_filter_options()
            for combo, key in (
                (self.sink_category_combo, "category"),
                (self.sink_severity_combo, "severity"),
            ):
                combo.clear()
                for value in sink_opts[key]:
                    combo.addItem("全部" if value == "all" else value, value)
                idx = combo.findData(ctrl.sink_filters[key])
                combo.setCurrentIndex(max(0, idx))
        finally:
            self._syncing = False
        self._fill_list(self.entry_list, ctrl.entry_labels(), None)
        self._fill_list(self.entry_tree_list, [
            (eid, label) for kind, eid, label in ctrl.entry_tree_rows() if kind == "entry"
        ], None)
        self._fill_list(self.sink_list, ctrl.sink_labels(), None)
        self._fill_list(self.paths_list, ctrl.path_labels(), ctrl.current_path_id)
        self._fill_list(self.unresolved_list, ctrl.unresolved_rows(), None)

        self.callgraph_caption.setText(ctrl.callgraph_caption)
        self.callgraph_list.clear()
        for depth, node, label in ctrl.callgraph_rows:
            item = QListWidgetItem("  " * depth + label)
            item.setData(0x0101, node)
            self.callgraph_list.addItem(item)
        self.path_tree_caption.setText(ctrl.path_tree_caption)
        self.path_tree_list.clear()
        for depth, node, label in ctrl.path_tree_rows:
            item = QListWidgetItem("  " * depth + label)
            item.setData(0x0101, node)
            self.path_tree_list.addItem(item)
        self.control_flow_text.setPlainText(ctrl.control_flow_text)
        self.source_header.setText(ctrl.source_header)
        self.source_text.setPlainText(ctrl.source_text)
        self.details_text.setPlainText(ctrl.path_details_text)
        self.quick_text.setPlainText(ctrl.quick_stats_text)
        self._refresh_rules()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


AuditTuiApp = AuditGuiApp
