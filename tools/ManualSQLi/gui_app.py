"""Qt 6 (PySide6) desktop GUI for ManualSQLi."""

from __future__ import annotations

from qt_support import Qt

import json
import queue
import threading
from typing import Any

from qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, TEXT, WARN,
    FontScale, QAbstractItemView, QCheckBox, QComboBox, QDialog, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QPlainTextEdit, QPushButton, QScrollArea, QSplitter, QTabWidget,
    QVBoxLayout, QWidget, clear_layout, ensure_qapp, fit_window, make_button,
)
from config.settings import Settings
from gui_controller import GuiController
from core.payload import PayloadTrace
from core.request import PreparedRequest
from models.result import ResponseData

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
LOCATIONS = ["url_param", "form", "json", "multipart"]
BODY_TYPES = ["none", "form", "json", "multipart"]


class ConfirmDialog(QDialog):
    def __init__(self, master, title: str, message: str, preview: str) -> None:
        super().__init__(master)
        self.setWindowTitle(title); self.setModal(True); self.resize(760, 520)
        layout = QVBoxLayout(self)
        head = QLabel(title); head.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(head)
        msg = QLabel(message); msg.setWordWrap(True); layout.addWidget(msg)
        box = QPlainTextEdit(); box.setReadOnly(True); box.setPlainText(preview)
        layout.addWidget(box, 1)
        row = QHBoxLayout(); row.addStretch(1)
        row.addWidget(make_button("取消", self.reject))
        row.addWidget(make_button("确认发送", self.accept, primary=True))
        layout.addLayout(row)


class ManualSQLiApp(QMainWindow):
    def __init__(
        self,
        settings: Settings | None = None,
        template=None,
        *,
        authorization_confirmed: bool = False,
        initial_trace: PayloadTrace | None = None,
        settings_path=None,
        controller: GuiController | None = None,
    ) -> None:
        self._qapp = ensure_qapp("ManualSQLi")
        super().__init__()
        self.controller = controller or GuiController(
            settings, template=template,
            authorization_confirmed=authorization_confirmed,
            initial_trace=initial_trace, settings_path=settings_path,
        )
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._send_thread: threading.Thread | None = None
        self._send_result: queue.Queue = queue.Queue()
        self._selected_response = -1
        self.setWindowTitle("ManualSQLi")
        fit_window(self, 1680, 960)
        self._build_ui()
        self._bind_shortcuts()
        self._refresh_form_from_template()
        self._refresh_rules()
        self._refresh_all()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)

        top = QFrame(); top.setObjectName("panel")
        tl = QHBoxLayout(top); tl.setContentsMargins(8, 6, 8, 6)
        brand = QLabel("ManualSQLi"); brand.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        tl.addWidget(brand)
        tag = QLabel("手动 SQL 注入请求测试工具 · 每次发送前确认 · 仅限授权目标"); tag.setStyleSheet(f"color: {MUTED};")
        tl.addWidget(tag, 1)
        self.auth_check = QCheckBox("已声明授权（--authorized）")
        self.auth_check.setChecked(bool(self.controller.authorization_confirmed))
        tl.addWidget(self.auth_check)
        tl.addWidget(make_button("设置", self.open_settings))
        tl.addWidget(make_button("发送 Ctrl+Enter", self.on_send, primary=True))
        tl.addWidget(make_button("退出 Ctrl+Q", self.close))
        outer.addWidget(top)

        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # left: request template
        left = QFrame(); left.setObjectName("panel"); left.setMinimumWidth(350)
        ll = QVBoxLayout(left); ll.setContentsMargins(6, 6, 6, 6)
        title = QLabel("请求模板"); title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); ll.addWidget(title)
        self.request_tabs = QTabWidget()
        struct_tab = QWidget(); sl = QVBoxLayout(struct_tab); sl.setContentsMargins(4, 4, 4, 4)
        sscroll = QScrollArea(); sscroll.setWidgetResizable(True)
        sw = QWidget(); form = QVBoxLayout(sw); form.setAlignment(Qt.AlignmentFlag.AlignTop)
        def add(label, widget):
            form.addWidget(QLabel(label)); form.addWidget(widget)
        self.method_combo = QComboBox(); self.method_combo.addItems(METHODS); add("HTTP 方法", self.method_combo)
        self.url_edit = QLineEdit(); self.url_edit.setPlaceholderText("https://host/search?id=1"); add("URL", self.url_edit)
        self.location_combo = QComboBox(); self.location_combo.addItems(LOCATIONS)
        self.location_combo.currentTextChanged.connect(self._on_location_changed); add("注入位置", self.location_combo)
        self.inject_edit = QLineEdit(); add("注入参数 / 路径", self.inject_edit)
        self.headers_box = QPlainTextEdit(); self.headers_box.setMaximumHeight(70); add("请求头（每行 Name: value）", self.headers_box)
        self.cookies_box = QPlainTextEdit(); self.cookies_box.setMaximumHeight(60); add("Cookie（每行 name=value）", self.cookies_box)
        self.body_combo = QComboBox(); self.body_combo.addItems(BODY_TYPES); add("请求体类型", self.body_combo)
        self.form_box = QPlainTextEdit(); self.form_box.setMaximumHeight(60); add("表单字段（每行 name=value）", self.form_box)
        self.json_box = QPlainTextEdit(); self.json_box.setMaximumHeight(70); add("JSON 请求体", self.json_box)
        self.multipart_box = QPlainTextEdit(); self.multipart_box.setMaximumHeight(60); add("multipart 字段（每行 name=value）", self.multipart_box)
        form.addWidget(make_button("应用模板", self.apply_template, primary=True))
        sscroll.setWidget(sw); sl.addWidget(sscroll)
        self.request_tabs.addTab(struct_tab, "结构化请求")

        raw_tab = QWidget(); rawl = QVBoxLayout(raw_tab); rawl.setContentsMargins(4, 4, 4, 4)
        raw_head = QHBoxLayout()
        raw_head.addWidget(QLabel("注入标记"))
        self.raw_marker_edit = QLineEdit("{{INJECT}}"); raw_head.addWidget(self.raw_marker_edit, 1)
        self.raw_scheme_combo = QComboBox(); self.raw_scheme_combo.addItems(["https", "http"]); raw_head.addWidget(self.raw_scheme_combo)
        rawl.addLayout(raw_head)
        raw_note = QLabel("完整 Raw HTTP/1.1 请求；注入标记放在希望替换的位置（不能放在 Host 头）。")
        raw_note.setWordWrap(True); raw_note.setStyleSheet(f"color: {MUTED};"); rawl.addWidget(raw_note)
        self.raw_box = QPlainTextEdit(); rawl.addWidget(self.raw_box, 1)
        rawl.addWidget(make_button("应用 Raw 模板", self.apply_template, primary=True))
        self.request_tabs.addTab(raw_tab, "Raw HTTP")
        ll.addWidget(self.request_tabs)
        splitter.addWidget(left)

        # center: payload & rules
        center = QFrame(); center.setObjectName("panel")
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6)
        title2 = QLabel("Payload 与转换规则"); title2.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); cl.addWidget(title2)
        cl.addWidget(QLabel("原始 Payload"))
        self.payload_box = QPlainTextEdit(); self.payload_box.setMaximumHeight(70)
        self.payload_box.textChanged.connect(self._schedule_preview)
        cl.addWidget(self.payload_box)
        btn_row = QHBoxLayout()
        btn_row.addWidget(make_button("生成预览", self.preview_now))
        btn_row.addWidget(make_button("复制最终 Payload", self.copy_final))
        btn_row.addWidget(make_button("发送", self.on_send, danger=True))
        cl.addLayout(btn_row)
        self.center_tabs = QTabWidget()
        rules_tab = QWidget(); rl = QVBoxLayout(rules_tab); rl.setContentsMargins(4, 4, 4, 4)
        add_row = QHBoxLayout()
        self.rule_combo = QComboBox()
        for spec in self.controller.rule_specs():
            self.rule_combo.addItem(spec.name, spec.name)
        add_row.addWidget(self.rule_combo)
        self.rule_params_edit = QLineEdit(); self.rule_params_edit.setPlaceholderText('参数 JSON，例如 {"old":"AND","new":"OR"}')
        add_row.addWidget(self.rule_params_edit, 1)
        add_row.addWidget(make_button("添加规则", self.add_rule_from_form))
        add_row.addWidget(make_button("重载自定义", self.reload_custom))
        rl.addLayout(add_row)
        self.rules_scroll = QScrollArea(); self.rules_scroll.setWidgetResizable(True)
        self.rules_container = QWidget(); self.rules_layout = QVBoxLayout(self.rules_container)
        self.rules_layout.setAlignment(Qt.AlignmentFlag.AlignTop); self.rules_layout.setSpacing(4)
        self.rules_scroll.setWidget(self.rules_container); rl.addWidget(self.rules_scroll, 1)
        self.center_tabs.addTab(rules_tab, "转换规则")
        self.trace_box = QPlainTextEdit(); self.trace_box.setReadOnly(True)
        self.center_tabs.addTab(self.trace_box, "Payload 轨迹")
        self.preview_box = QPlainTextEdit(); self.preview_box.setReadOnly(True)
        self.center_tabs.addTab(self.preview_box, "HTTP 请求预览")
        cl.addWidget(self.center_tabs, 1)
        splitter.addWidget(center)

        # right: responses/history
        right = QFrame(); right.setObjectName("panel"); right.setMinimumWidth(380)
        rrl = QVBoxLayout(right); rrl.setContentsMargins(6, 6, 6, 6)
        self.right_tabs = QTabWidget()
        resp_tab = QWidget(); respl = QVBoxLayout(resp_tab); respl.setContentsMargins(4, 4, 4, 4)
        respl.addWidget(QLabel("本次会话响应"))
        self.response_list = QListWidget(); self.response_list.setMaximumHeight(130)
        self.response_list.itemClicked.connect(self._on_response_clicked)
        respl.addWidget(self.response_list)
        search_row = QHBoxLayout()
        self.search_edit = QLineEdit(); self.search_edit.setPlaceholderText("在响应正文中搜索")
        self.search_edit.returnPressed.connect(self.search_current_response)
        search_row.addWidget(self.search_edit, 1)
        search_row.addWidget(make_button("搜索", self.search_current_response))
        search_row.addWidget(make_button("差异", self.diff_current_response))
        respl.addLayout(search_row)
        self.response_box = QPlainTextEdit(); self.response_box.setReadOnly(True)
        respl.addWidget(self.response_box, 1)
        self.right_tabs.addTab(resp_tab, "响应")
        hist_tab = QWidget(); hl = QVBoxLayout(hist_tab); hl.setContentsMargins(4, 4, 4, 4)
        hhead = QHBoxLayout(); hhead.addWidget(QLabel("SQLite 历史（点击加载模板与 Payload）"), 1)
        hhead.addWidget(make_button("刷新", self.refresh_history)); hl.addLayout(hhead)
        self.history_list = QListWidget(); hl.addWidget(self.history_list, 1)
        self.history_list.itemClicked.connect(self._on_history_clicked)
        self.right_tabs.addTab(hist_tab, "历史")
        rrl.addWidget(self.right_tabs)
        splitter.addWidget(right)
        splitter.setSizes([390, 640, 470])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+Return", self.on_send),
            ("Ctrl+Enter", self.on_send), ("Ctrl+P", self.preview_now),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # ------------------------------------------------------------- template
    def _set_box(self, box: QPlainTextEdit, text: str) -> None:
        box.setPlainText(text)

    def _refresh_form_from_template(self) -> None:
        values = self.controller.template_form_values()
        self._syncing = True
        try:
            if values["raw_mode"]:
                self.request_tabs.setCurrentIndex(1)
                self.raw_marker_edit.setText(values["raw_marker"])
                idx = self.raw_scheme_combo.findText(values["raw_scheme"])
                if idx >= 0: self.raw_scheme_combo.setCurrentIndex(idx)
                self._set_box(self.raw_box, values["raw_text"])
            else:
                self.request_tabs.setCurrentIndex(0)
                idx = self.method_combo.findText(values["method"])
                if idx >= 0: self.method_combo.setCurrentIndex(idx)
                self.url_edit.setText(values["url"])
                idx = self.location_combo.findText(values["location"] if values["location"] in LOCATIONS else "url_param")
                if idx >= 0: self.location_combo.setCurrentIndex(idx)
                self.inject_edit.setText(values["inject"] or "id")
                idx = self.body_combo.findText(values["body_type"] if values["body_type"] in BODY_TYPES else "none")
                if idx >= 0: self.body_combo.setCurrentIndex(idx)
                self._set_box(self.headers_box, values["headers_text"])
                self._set_box(self.cookies_box, values["cookies_text"])
                self._set_box(self.form_box, values["form_text"])
                self._set_box(self.json_box, values["json_text"])
                self._set_box(self.multipart_box, values["multipart_text"])
        finally:
            self._syncing = False

    def _on_location_changed(self, loc: str) -> None:
        if self._syncing:
            return
        if loc in BODY_TYPES:
            idx = self.body_combo.findText(loc)
            if idx >= 0: self.body_combo.setCurrentIndex(idx)

    def collect_template_form(self) -> dict[str, Any]:
        raw_mode = self.request_tabs.currentIndex() == 1
        return {
            "raw_mode": raw_mode,
            "method": self.method_combo.currentText(),
            "url": self.url_edit.text(),
            "inject": self.inject_edit.text(),
            "location": self.location_combo.currentText(),
            "headers_text": self.headers_box.toPlainText(),
            "cookies_text": self.cookies_box.toPlainText(),
            "body_type": self.body_combo.currentText(),
            "form_text": self.form_box.toPlainText(),
            "json_text": self.json_box.toPlainText(),
            "multipart_text": self.multipart_box.toPlainText(),
            "raw_text": self.raw_box.toPlainText(),
            "raw_marker": self.raw_marker_edit.text(),
            "raw_scheme": self.raw_scheme_combo.currentText(),
        }

    def apply_template(self) -> None:
        try:
            self.controller.build_template(**self.collect_template_form())
        except Exception as exc:
            self.controller.feedback = f"模板错误: {exc}"
            self._refresh_status(); return
        self._schedule_preview()

    # ------------------------------------------------------------- pipeline
    def _schedule_preview(self) -> None:
        from PySide6.QtCore import QTimer
        if getattr(self, "_preview_timer", None) is not None:
            self._preview_timer.stop()
        self._preview_timer = QTimer(self); self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(150); self._preview_timer.timeout.connect(self.preview_now)
        self._preview_timer.start()

    def preview_now(self) -> None:
        payload = self.payload_box.toPlainText()
        trace = self.controller.compute_trace(payload)
        prepared = self.controller.preview_request(trace) if trace is not None else None
        self.trace_box.setPlainText(self.controller.format_trace(trace))
        self.preview_box.setPlainText(self.controller.format_prepared(prepared))
        self._refresh_status()

    def copy_final(self) -> None:
        trace = self.controller.last_trace or self.controller.compute_trace(self.payload_box.toPlainText())
        if trace is None:
            return
        self._qapp.clipboard().setText(trace.final)
        self.controller.feedback = f"已复制最终 Payload（{len(trace.final)} 字符）"
        self._refresh_status()

    # ------------------------------------------------------------- rules UI
    def add_rule_from_form(self) -> None:
        name = self.rule_combo.currentData() or self.rule_combo.currentText()
        raw = self.rule_params_edit.text().strip()
        if raw:
            try:
                params = json.loads(raw)
            except json.JSONDecodeError as exc:
                self.controller.feedback = f"参数 JSON 无效: {exc}"; self._refresh_status(); return
            if not isinstance(params, dict):
                self.controller.feedback = "参数必须是 JSON 对象"; self._refresh_status(); return
        else:
            params = self.controller.describe_rule_params(name)
        if self.controller.add_rule(name, params):
            self.rule_params_edit.clear()
        self._refresh_rules(); self._refresh_status()

    def reload_custom(self) -> None:
        self.controller.reload_custom()
        self.rule_combo.clear()
        for spec in self.controller.rule_specs():
            self.rule_combo.addItem(spec.name, spec.name)
        self._refresh_rules(); self._refresh_status()

    def _refresh_rules(self) -> None:
        clear_layout(self.rules_layout)
        rows = self.controller.rule_rows()
        if not rows:
            label = QLabel("（尚未添加转换规则；原始 Payload 将直接使用）")
            label.setStyleSheet(f"color: {MUTED};"); self.rules_layout.addWidget(label); return
        for row in rows:
            box = QFrame(); box.setObjectName("panel")
            bl = QHBoxLayout(box); bl.setContentsMargins(6, 4, 6, 4)
            check = QCheckBox()
            check.setChecked(bool(row["enabled"]))
            check.toggled.connect(lambda checked, i=row["index"]: self._toggle_rule(i, checked))
            bl.addWidget(check)
            params_text = ", ".join(f"{k}={v!r}" for k, v in row["params"].items()) or "默认参数"
            label = QLabel(f"#{row['index']} {row['label']} ({row['name']})\n{params_text}")
            label.setWordWrap(True); bl.addWidget(label, 1)
            bl.addWidget(make_button("↑", lambda _c=False, i=row["index"]: self._move_rule(i, i - 1)))
            bl.addWidget(make_button("↓", lambda _c=False, i=row["index"]: self._move_rule(i, i + 1)))
            bl.addWidget(make_button("参数", lambda _c=False, i=row["index"]: self._edit_rule_params(i)))
            bl.addWidget(make_button("×", lambda _c=False, i=row["index"]: self._remove_rule(i), danger=True))
            self.rules_layout.addWidget(box)

    def _toggle_rule(self, index: int, enabled: bool) -> None:
        if self._syncing:
            return
        self.controller.toggle_rule(index, enabled)
        self._refresh_rules(); self._refresh_status(); self.preview_now()

    def _move_rule(self, old: int, new: int) -> None:
        if self.controller.move_rule(old, new):
            self._refresh_rules(); self._refresh_status(); self.preview_now()

    def _remove_rule(self, index: int) -> None:
        if self.controller.remove_rule(index):
            self._refresh_rules(); self._refresh_status(); self.preview_now()

    def _edit_rule_params(self, index: int) -> None:
        ctrl = self.controller
        rows = ctrl.rule_rows()
        row = next((r for r in rows if r["index"] == index), None)
        if row is None:
            return
        dialog = QDialog(self); dialog.setWindowTitle(f"编辑规则 #{index} 参数"); dialog.resize(520, 420)
        layout = QVBoxLayout(dialog)
        head = QLabel(f"规则 #{index}: {row['name']}"); head.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(head)
        layout.addWidget(QLabel("参数 JSON（对象）；留空或删除键将使用默认值。"))
        box = QPlainTextEdit(); box.setPlainText(json.dumps(row["params"], ensure_ascii=False, indent=2))
        layout.addWidget(box, 1)
        error = QLabel(""); error.setStyleSheet(f"color: {ERR};"); layout.addWidget(error)
        buttons = QHBoxLayout(); buttons.addStretch(1)
        buttons.addWidget(make_button("取消", dialog.reject))
        def confirm():
            raw = box.toPlainText().strip()
            try:
                params = json.loads(raw) if raw else {}
            except json.JSONDecodeError as exc:
                error.setText(f"JSON 无效: {exc}"); return
            if not isinstance(params, dict):
                error.setText("参数必须是 JSON 对象"); return
            if ctrl.update_rule_params(index, params):
                dialog.accept(); self._refresh_rules(); self._refresh_status(); self.preview_now()
            else:
                error.setText(ctrl.feedback)
        buttons.addWidget(make_button("保存", confirm, primary=True))
        layout.addLayout(buttons)
        dialog.exec()

    # ---------------------------------------------------------------- send
    def on_send(self) -> None:
        ctrl = self.controller
        if self._send_thread is not None and self._send_thread.is_alive():
            return
        try:
            ctrl.build_template(**self.collect_template_form())
        except Exception as exc:
            ctrl.feedback = f"模板错误: {exc}"; self._refresh_status(); return
        trace = ctrl.compute_trace(self.payload_box.toPlainText())
        if trace is None:
            self._refresh_status(); return
        prepared = ctrl.preview_request(trace)
        if prepared is None:
            self._refresh_status(); return
        self.trace_box.setPlainText(ctrl.format_trace(trace))
        self.preview_box.setPlainText(ctrl.format_prepared(prepared))
        if ctrl.needs_authorization(prepared):
            host = ctrl.host_for_prepared(prepared)
            dialog = ConfirmDialog(
                self, "确认目标授权",
                f"即将首次向主机 {host} 发送请求。\n请确认你已获得该目标的明确手动测试授权；本工具不会跳过逐次发送确认。",
                ctrl.format_prepared(prepared),
            )
            if dialog.exec() != QDialog.DialogCode.Accepted:
                ctrl.feedback = "已取消发送（未确认授权）"; self._refresh_status(); return
            ctrl.approve_host(prepared)
        message = (
            f"即将发送 {prepared.method} {prepared.url}\n"
            "默认不发送：请核对 Payload、转换链与最终 HTTP 请求。"
        )
        dialog = ConfirmDialog(self, "确认发送请求", message, ctrl.format_prepared(prepared))
        if dialog.exec() != QDialog.DialogCode.Accepted:
            ctrl.feedback = "已取消发送"; self._refresh_status(); return
        ctrl.feedback = "请求发送中…"; self._refresh_status()

        def worker() -> None:
            response = ctrl.send_prepared(prepared, trace)
            self._send_result.put(response)

        self._send_thread = threading.Thread(target=worker, daemon=True)
        self._send_thread.start()
        self._poll_send()

    def _poll_send(self) -> None:
        from PySide6.QtCore import QTimer
        if self._send_thread is not None and self._send_thread.is_alive():
            QTimer.singleShot(100, self._poll_send); return
        response = None
        try:
            response = self._send_result.get_nowait()
        except queue.Empty:
            pass
        self._refresh_responses()
        self.refresh_history()
        if response is not None:
            self._selected_response = len(self.controller.responses) - 1
            self._show_response(self._selected_response)
        self._refresh_status()

    # ------------------------------------------------------- responses/history
    def _refresh_responses(self) -> None:
        self.response_list.clear()
        for index, (history_id, response, _prepared, _entry) in enumerate(self.controller.responses):
            label = f"#{history_id if history_id is not None else '-'} · HTTP {response.status_code} · {response.elapsed_ms:.0f}ms · {len(response.body)} 字符"
            item = QListWidgetItem(label); item.setData(0x0100, index)
            self.response_list.addItem(item)
            if index == self._selected_response:
                self.response_list.setCurrentItem(item)

    def _on_response_clicked(self, item: QListWidgetItem) -> None:
        self._show_response(item.data(0x0100))

    def _show_response(self, index: int) -> None:
        responses = self.controller.responses
        if not (0 <= index < len(responses)):
            return
        self._selected_response = index
        _hid, response, _prepared, _entry = responses[index]
        self.response_box.setPlainText(self.controller.format_response(response))
        self._refresh_responses()

    def search_current_response(self) -> None:
        responses = self.controller.responses
        if not (0 <= self._selected_response < len(responses)):
            self.controller.feedback = "请先选择一条响应"; self._refresh_status(); return
        response = responses[self._selected_response][1]
        self.controller.feedback = self.controller.search_response(response, self.search_edit.text())
        self.response_box.setPlainText(self.controller.feedback)
        self._refresh_status()

    def diff_current_response(self) -> None:
        responses = self.controller.responses
        if self._selected_response <= 0 or self._selected_response >= len(responses):
            self.controller.feedback = "需要至少两条响应，并选择较新的一条"; self._refresh_status(); return
        previous = responses[self._selected_response - 1][1]
        current = responses[self._selected_response][1]
        diff = self.controller.diff_responses(previous, current)
        self.response_box.setPlainText(diff or "（两次响应正文相同）")

    def refresh_history(self) -> None:
        self.history_list.clear()
        try:
            rows = self.controller.history_rows(limit=100)
        except Exception as exc:
            self.history_list.addItem(f"读取历史失败: {exc}"); return
        if not rows:
            self.history_list.addItem("（尚无历史记录）"); return
        for summary in rows:
            item = QListWidgetItem(self.controller.history_row_label(summary))
            item.setData(0x0100, summary.id)
            self.history_list.addItem(item)

    def _on_history_clicked(self, item: QListWidgetItem) -> None:
        hid = item.data(0x0100)
        if not isinstance(hid, int):
            return
        ctrl = self.controller
        if not ctrl.load_history(hid):
            self._refresh_status(); return
        self._refresh_form_from_template()
        trace = ctrl.last_trace
        if trace is not None:
            self.payload_box.blockSignals(True)
            self.payload_box.setPlainText(trace.original)
            self.payload_box.blockSignals(False)
            self.trace_box.setPlainText(ctrl.format_trace(trace))
            prepared = ctrl.preview_request(trace)
            self.preview_box.setPlainText(ctrl.format_prepared(prepared))
        response = ctrl.load_history_for_response(hid)
        if response is not None:
            self.response_box.setPlainText(ctrl.format_response(response))
        self._refresh_status()

    # -------------------------------------------------------------- settings
    def open_settings(self) -> None:
        settings = self.controller.settings
        dialog = QDialog(self); dialog.setWindowTitle("设置"); dialog.resize(520, 560)
        layout = QVBoxLayout(dialog)
        grid = QVBoxLayout()
        def field(label, value):
            grid.addWidget(QLabel(label)); entry = QLineEdit(str(value)); grid.addWidget(entry); return entry
        timeout_edit = field("timeout（秒）", settings.timeout)
        proxy_edit = field("proxy（留空为无）", settings.proxy or "")
        max_resp_edit = field("max_response_bytes", settings.max_response_bytes)
        max_disp_edit = field("max_display_chars", settings.max_display_chars)
        verify_check = QCheckBox("校验 TLS 证书 (verify_tls)"); verify_check.setChecked(settings.verify_tls); grid.addWidget(verify_check)
        redirect_check = QCheckBox("跟随重定向 (follow_redirects)"); redirect_check.setChecked(settings.follow_redirects); grid.addWidget(redirect_check)
        sensitive_check = QCheckBox("历史中保存敏感请求头 (store_sensitive_history)"); sensitive_check.setChecked(settings.store_sensitive_history); grid.addWidget(sensitive_check)
        layout.addLayout(grid)
        error = QLabel(""); error.setStyleSheet(f"color: {ERR};"); layout.addWidget(error)
        buttons = QHBoxLayout(); buttons.addStretch(1); buttons.addWidget(make_button("取消", dialog.reject))
        def confirm():
            ok = self.controller.update_settings(
                timeout=timeout_edit.text(), verify_tls=verify_check.isChecked(),
                follow_redirects=redirect_check.isChecked(), proxy=proxy_edit.text(),
                max_response_bytes=max_resp_edit.text(), max_display_chars=max_disp_edit.text(),
                store_sensitive_history=sensitive_check.isChecked(),
            )
            if ok:
                dialog.accept(); self._refresh_status()
            else:
                error.setText(self.controller.feedback)
        buttons.addWidget(make_button("保存", confirm, primary=True))
        layout.addLayout(buttons)
        dialog.exec()

    def _refresh_status(self) -> None:
        ctrl = self.controller
        text = ctrl.feedback
        if ctrl.warnings:
            text += "  │  警告: " + "；".join(ctrl.warnings[-3:])
        self.status_label.setText(text)
        self.status_label.setStyleSheet(
            f"background: {CARD}; padding: 5px 8px; color: {WARN if ctrl.warnings else TEXT};"
        )

    def _refresh_all(self) -> None:
        if self.controller.last_trace is not None:
            self.payload_box.blockSignals(True)
            self.payload_box.setPlainText(self.controller.last_trace.original)
            self.payload_box.blockSignals(False)
        self.preview_now()
        self._refresh_responses()
        self.refresh_history()
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop
