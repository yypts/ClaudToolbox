"""Qt 6 (PySide6) desktop GUI for taint-tui."""

from __future__ import annotations

from .qt_support import Qt

import queue
import threading
from pathlib import Path
from typing import Any

from .qt_support import (
    ACCENT, BG, CARD, ERR, MUTED, OK, PANEL, TEXT, WARN,
    FontScale, QAbstractItemView, QCheckBox, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit,
    QPushButton, QScrollArea, QSplitter, QTabWidget, QVBoxLayout, QWidget,
    ensure_qapp, fit_window, make_button,
)
from .controller import TaintController, collect_config
from .core.config import AppConfig


class TaintGuiApp(QMainWindow):
    def __init__(
        self,
        binary_path: str,
        *,
        config: AppConfig | None = None,
        config_path: str | None = None,
        use_cache: bool = True,
        angr_override: bool | None = None,
    ) -> None:
        self._qapp = ensure_qapp("taint-tui")
        super().__init__()
        self.controller = TaintController(
            binary_path, config=config, config_path=config_path,
            use_cache=use_cache, angr_override=angr_override,
        )
        self._font = FontScale(self._qapp, self)
        self._analysis_thread: threading.Thread | None = None
        self._analysis_queue: queue.Queue = queue.Queue()
        self._angr_thread: threading.Thread | None = None
        self._angr_cancel: threading.Event | None = None
        self._syncing = False
        self.setWindowTitle("taint-tui")
        fit_window(self, 1580, 940)
        self._build_ui()
        self._bind_shortcuts()
        self._apply_config_to_options(self.controller.config)
        self._refresh_all()
        self._start_analysis()

    # layout ---------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)

        top = QFrame(); top.setObjectName("panel")
        top_layout = QVBoxLayout(top); top_layout.setContentsMargins(8, 6, 8, 6)
        self.topbar = QLabel("正在加载 taint-tui…")
        self.topbar.setWordWrap(True)
        top_layout.addWidget(self.topbar)
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(300)
        left_layout = QVBoxLayout(left); left_layout.setContentsMargins(6, 6, 6, 6)
        self.left_tabs = QTabWidget()

        source_tab = QWidget(); sl = QVBoxLayout(source_tab); sl.setContentsMargins(4, 4, 4, 4)
        self.source_summary = QLabel("未识别到输入源"); self.source_summary.setStyleSheet(f"color: {MUTED};")
        sl.addWidget(self.source_summary)
        self.source_list = self._make_list(); sl.addWidget(self.source_list, 1)
        self.source_detail = QLabel("点击一行查看调用源详情并定位反汇编调用点。")
        self.source_detail.setWordWrap(True); self.source_detail.setStyleSheet(f"color: {MUTED};")
        sl.addWidget(self.source_detail)
        self.left_tabs.addTab(source_tab, "输入源")

        func_tab = QWidget(); fl = QVBoxLayout(func_tab); fl.setContentsMargins(4, 4, 4, 4)
        self.function_summary = QLabel("函数列表"); self.function_summary.setStyleSheet(f"color: {MUTED};")
        fl.addWidget(self.function_summary)
        self.function_list = self._make_list(); fl.addWidget(self.function_list, 1)
        self.function_detail = QLabel("点击一行切换当前函数并定位反汇编。")
        self.function_detail.setWordWrap(True); self.function_detail.setStyleSheet(f"color: {MUTED};")
        fl.addWidget(self.function_detail)
        self.left_tabs.addTab(func_tab, "函数")

        opt_tab = QWidget(); ol = QVBoxLayout(opt_tab); ol.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        opt_widget = QWidget(); form = QVBoxLayout(opt_widget); form.setAlignment(Qt.AlignmentFlag.AlignTop)
        form.addWidget(QLabel("最大传播步骤数 (max_propagation_depth)"))
        self.opt_depth = QLineEdit(); form.addWidget(self.opt_depth)
        form.addWidget(QLabel("最大路径数 (max_paths)"))
        self.opt_paths = QLineEdit(); form.addWidget(self.opt_paths)
        form.addWidget(QLabel("最大跨函数轮数 (max_rounds)"))
        self.opt_rounds = QLineEdit(); form.addWidget(self.opt_rounds)
        self.opt_angr = QCheckBox("启用 angr 符号执行增强"); form.addWidget(self.opt_angr)
        self.opt_angr_hint = QLabel(""); self.opt_angr_hint.setWordWrap(True)
        self.opt_angr_hint.setStyleSheet(f"color: {MUTED};"); form.addWidget(self.opt_angr_hint)
        form.addWidget(QLabel("angr 超时（秒）"))
        self.opt_angr_timeout = QLineEdit(); form.addWidget(self.opt_angr_timeout)
        form.addWidget(QLabel("angr 最大探索步数"))
        self.opt_angr_steps = QLineEdit(); form.addWidget(self.opt_angr_steps)
        form.addWidget(QLabel("angr 最大状态数"))
        self.opt_angr_states = QLineEdit(); form.addWidget(self.opt_angr_states)
        self.btn_reanalyze = make_button("重新分析", self.reanalyze, primary=True)
        form.addWidget(self.btn_reanalyze)
        self.btn_abort = make_button("中止 angr", self._abort_angr)
        self.btn_abort.setEnabled(False); form.addWidget(self.btn_abort)
        note = QLabel("提示：修改输入后点击“重新分析”生效。配置会保存到 ~/.taint-tui/config.yaml。")
        note.setWordWrap(True); note.setStyleSheet(f"color: {MUTED};"); form.addWidget(note)
        scroll.setWidget(opt_widget); ol.addWidget(scroll)
        self.left_tabs.addTab(opt_tab, "选项")
        left_layout.addWidget(self.left_tabs)
        splitter.addWidget(left)

        # center
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6)
        self.center_tabs = QTabWidget()

        disasm_tab = QWidget(); dl = QVBoxLayout(disasm_tab); dl.setContentsMargins(4, 4, 4, 4)
        self.disasm_title = QLabel("未选择函数"); self.disasm_title.setStyleSheet(f"color: {ACCENT};")
        self.disasm_title.setWordWrap(True); dl.addWidget(self.disasm_title)
        search_row = QHBoxLayout()
        self.disasm_search = QLineEdit()
        self.disasm_search.setPlaceholderText("地址或助记符/操作数，Enter 定位或筛选")
        self.disasm_search.returnPressed.connect(self._search_disasm)
        search_row.addWidget(self.disasm_search, 1)
        search_row.addWidget(make_button("定位", self._search_disasm))
        search_row.addWidget(make_button("清除", self._clear_search))
        dl.addLayout(search_row)
        self.disasm_text = QPlainTextEdit(); self.disasm_text.setReadOnly(True)
        dl.addWidget(self.disasm_text, 1)
        self.center_tabs.addTab(disasm_tab, "反汇编")

        cfg_tab = QWidget(); cfl = QVBoxLayout(cfg_tab); cfl.setContentsMargins(4, 4, 4, 4)
        self.cfg_title = QLabel("CFG"); self.cfg_title.setStyleSheet(f"color: {ACCENT};")
        self.cfg_title.setWordWrap(True); cfl.addWidget(self.cfg_title)
        self.cfg_text = QPlainTextEdit(); self.cfg_text.setReadOnly(True)
        cfl.addWidget(self.cfg_text, 1)
        self.center_tabs.addTab(cfg_tab, "CFG")

        path_tab = QWidget(); pl = QVBoxLayout(path_tab); pl.setContentsMargins(4, 4, 4, 4)
        self.path_list = self._make_list(); pl.addWidget(self.path_list, 1)
        self.path_preview = QPlainTextEdit(); self.path_preview.setReadOnly(True)
        pl.addWidget(self.path_preview, 1)
        self.center_tabs.addTab(path_tab, "传播路径")
        cl.addWidget(self.center_tabs)
        splitter.addWidget(center)

        # right
        right = QFrame(); right.setObjectName("panel")
        rl = QVBoxLayout(right); rl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        self.detail_text = QPlainTextEdit(); self.detail_text.setReadOnly(True)
        self.right_tabs.addTab(self.detail_text, "路径详情")
        sink_tab = QWidget(); skl = QVBoxLayout(sink_tab); skl.setContentsMargins(4, 4, 4, 4)
        self.sink_summary = QLabel("Sink 列表"); self.sink_summary.setStyleSheet(f"color: {MUTED};")
        skl.addWidget(self.sink_summary)
        self.sink_list = self._make_list(); skl.addWidget(self.sink_list, 1)
        self.sink_detail = QLabel("点击一行定位反汇编。")
        self.sink_detail.setWordWrap(True); self.sink_detail.setStyleSheet(f"color: {MUTED};")
        skl.addWidget(self.sink_detail)
        self.right_tabs.addTab(sink_tab, "Sink")
        self.log_text = QPlainTextEdit(); self.log_text.setReadOnly(True)
        self.right_tabs.addTab(self.log_text, "日志")
        rl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([330, 700, 450])

        self.status_label = QLabel("")
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 4px 8px;")
        outer.addWidget(self.status_label)

        self.source_list.itemClicked.connect(self._select_source)
        self.function_list.itemClicked.connect(self._select_function)
        self.sink_list.itemClicked.connect(self._select_sink)
        self.path_list.itemClicked.connect(self._select_path)

    def _make_list(self) -> QListWidget:
        widget = QListWidget(); widget.setUniformItemSizes(True)
        widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        return widget

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (("Ctrl+Q", self.close), ("Ctrl+R", self.reanalyze), ("F5", self._focus_disasm_search)):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    def _focus_disasm_search(self) -> None:
        self.center_tabs.setCurrentIndex(0)
        self.disasm_search.setFocus(); self.disasm_search.selectAll()

    # analysis -------------------------------------------------------------
    def _apply_config_to_options(self, config: AppConfig) -> None:
        self._syncing = True
        try:
            self.opt_depth.setText(str(config.max_propagation_depth))
            self.opt_paths.setText(str(config.max_paths))
            self.opt_rounds.setText(str(config.max_rounds))
            self.opt_angr_timeout.setText(f"{config.angr_timeout:g}")
            self.opt_angr_steps.setText(str(config.angr_max_steps))
            self.opt_angr_states.setText(str(config.angr_max_states))
            if self.controller.angr_available:
                self.opt_angr.setEnabled(True)
                self.opt_angr.setChecked(bool(config.angr_enabled))
                self.opt_angr_hint.setText(
                    "angr 可用：仅在你勾选并点击“重新分析”后运行。符号执行不启动真实进程，但可能耗时或路径爆炸，可设置超时/步数并中止。"
                )
                self.opt_angr_hint.setStyleSheet(f"color: {ACCENT};")
            else:
                self.opt_angr.setChecked(False); self.opt_angr.setEnabled(False)
                self.opt_angr_hint.setText("angr 不可用，仅使用静态传播模式（复选框已置灰）。")
                self.opt_angr_hint.setStyleSheet(f"color: {WARN};")
        finally:
            self._syncing = False

    def _start_analysis(self) -> None:
        ctrl = self.controller
        if self._analysis_thread is not None and self._analysis_thread.is_alive():
            return
        ctrl.analysis_in_progress = True
        ctrl.cache_status = "分析中…"
        ctrl.feedback = "静态分析运行中（只读文件字节，不执行目标）"
        self.btn_reanalyze.setEnabled(False); self.btn_reanalyze.setText("分析中…")
        self._refresh_all()

        def worker() -> None:
            ctrl.analyze()
            self._analysis_queue.put("done")

        self._analysis_thread = threading.Thread(target=worker, daemon=True)
        self._analysis_thread.start()
        self._poll_analysis()

    def _poll_analysis(self) -> None:
        from PySide6.QtCore import QTimer
        if self._analysis_thread is not None and self._analysis_thread.is_alive():
            self._refresh_status()
            QTimer.singleShot(100, self._poll_analysis)
            return
        self.btn_reanalyze.setEnabled(True); self.btn_reanalyze.setText("重新分析")
        self._refresh_all()
        ctrl = self.controller
        if ctrl.config.angr_enabled and ctrl.angr_available and ctrl.static_result is not None:
            self._start_angr()

    def _start_angr(self) -> None:
        ctrl = self.controller
        if self._angr_thread is not None and self._angr_thread.is_alive():
            return
        event = threading.Event(); self._angr_cancel = event
        self.btn_abort.setEnabled(True)

        def worker() -> None:
            result = ctrl.start_angr(ctrl.config, event, log_cb=lambda line: ctrl.logs.append(line))
            if result is not None:
                ctrl.finish_angr(result, ctrl.static_result)

        self._angr_thread = threading.Thread(target=worker, daemon=True)
        self._angr_thread.start()
        self._refresh_all()
        self._poll_angr()

    def _poll_angr(self) -> None:
        from PySide6.QtCore import QTimer
        self._refresh_log_and_status()
        if self._angr_thread is not None and self._angr_thread.is_alive():
            QTimer.singleShot(250, self._poll_angr)
            return
        self.btn_abort.setEnabled(False)
        self._refresh_all()

    def _abort_angr(self) -> None:
        self.controller.abort_angr()
        self._refresh_all()

    def reanalyze(self) -> None:
        ctrl = self.controller
        if self._analysis_thread is not None and self._analysis_thread.is_alive():
            return
        cfg, _enabled = collect_config(
            ctrl.config,
            depth=self.opt_depth.text(), paths=self.opt_paths.text(), rounds=self.opt_rounds.text(),
            angr_enabled=bool(self.opt_angr.isChecked()), angr_available=ctrl.angr_available,
            angr_timeout=self.opt_angr_timeout.text(), angr_steps=self.opt_angr_steps.text(),
            angr_states=self.opt_angr_states.text(),
        )
        try:
            saved = cfg.save(ctrl.config_path)
            ctrl.logs.append(f"[config] 配置已保存: {saved}")
        except OSError as exc:
            ctrl.logs.append(f"[warn] 配置保存失败（仍以当前参数分析）: {exc}")
        ctrl.config = cfg; ctrl.use_cache = bool(cfg.cache_enabled)
        ctrl.feedback = "已提交重新分析请求"
        self._apply_config_to_options(cfg)
        self._start_analysis()

    # actions --------------------------------------------------------------
    def _selected_id(self, widget: QListWidget) -> str | None:
        item = widget.currentItem()
        return item.data(0x0100) if item is not None else None

    def _select_source(self) -> None:
        ctrl = self.controller
        sid = self._selected_id(self.source_list)
        if not sid or ctrl.result is None:
            return
        src = ctrl.result.source_by_id(sid)
        if src is None:
            return
        ctrl.source_row_detail(sid)
        ctrl.navigate_to(src.address, src.function, f"输入源 {src.id} @ 0x{src.address:x}")
        self.center_tabs.setCurrentIndex(0)
        self._refresh_all()

    def _select_function(self) -> None:
        ctrl = self.controller
        fid = self._selected_id(self.function_list)
        if not fid or ctrl.result is None:
            return
        func = ctrl.result.function_by_id(fid)
        if func is None:
            return
        ctrl.function_row_detail(fid)
        ctrl.select_function(func.id, address=func.address)
        ctrl.feedback = f"当前函数: {func.name} @ 0x{func.address:x}"
        self.center_tabs.setCurrentIndex(0)
        self._refresh_all()

    def _select_sink(self) -> None:
        ctrl = self.controller
        sid = self._selected_id(self.sink_list)
        if not sid or ctrl.result is None:
            return
        sink = ctrl.result.sink_by_id(sid)
        if sink is None:
            return
        ctrl.sink_row_detail(sid)
        ctrl.navigate_to(sink.address, sink.function, f"Sink {sink.id} ({sink.kind}) @ 0x{sink.address:x}")
        self.center_tabs.setCurrentIndex(0)
        self._refresh_all()

    def _select_path(self) -> None:
        pid = self._selected_id(self.path_list)
        if pid and self.controller.select_path(pid):
            self.right_tabs.setCurrentIndex(0)
            self._refresh_all()

    def _search_disasm(self) -> None:
        self.controller.search_disasm(self.disasm_search.text())
        self._refresh_all()

    def _clear_search(self) -> None:
        self.disasm_search.clear()
        self.controller.clear_disasm_search()
        self._refresh_all()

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

    def _refresh_log_and_status(self) -> None:
        ctrl = self.controller
        self.log_text.setPlainText("\n".join(ctrl.logs))
        self.topbar.setText(ctrl.topbar_text())
        self.status_label.setText(ctrl.status_text())
        self.btn_abort.setEnabled(bool(ctrl.angr_running))

    def _refresh_status(self) -> None:
        self._refresh_log_and_status()

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self.topbar.setText(ctrl.topbar_text())
        if ctrl.result is None:
            self.source_summary.setText("未识别到输入源")
            self.function_summary.setText("函数列表")
            self.sink_summary.setText("Sink 列表")
        else:
            self.source_summary.setText(f"输入源 {len(ctrl.result.sources)} 个（规则: sources.yaml / syscalls.yaml）")
            self.function_summary.setText(f"识别函数 {len(ctrl.result.functions)} 个（符号表 + 递归下降 + 序言扫描）")
            self.sink_summary.setText(f"TaintSink {len(ctrl.result.sinks)} 个（仅表示可控性，不判断可利用性）")
        self.source_detail.setText(ctrl.source_detail)
        self.function_detail.setText(ctrl.function_detail)
        self.sink_detail.setText(ctrl.sink_detail)
        self._fill_list(self.source_list, ctrl.source_labels(), None)
        self._fill_list(self.function_list, ctrl.function_labels(), ctrl.selected_function_id)
        self._fill_list(self.path_list, ctrl.path_labels(), ctrl.selected_path_id)
        self._fill_list(self.sink_list, ctrl.sink_labels(), None)
        self.disasm_title.setText(ctrl.disasm_title)
        self.disasm_text.setPlainText("\n".join(ctrl.disasm_lines))
        self.cfg_title.setText(ctrl.cfg_title)
        self.cfg_text.setPlainText("\n".join(ctrl.cfg_lines))
        self.path_preview.setPlainText(ctrl.path_preview)
        self.detail_text.setPlainText(ctrl.path_detail)
        self._refresh_log_and_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


TaintTUIApp = TaintGuiApp
