"""recon-tui Qt 6 主应用：三栏布局、阶段确认、中止恢复、报告导出。"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..qt_support import (
    ACCENT,
    BG,
    BORDER,
    CARD,
    ERR,
    MUTED,
    OK,
    PANEL,
    TEXT,
    WARN,
    FontScale,
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSplitter,
    Qt,
    QTimer,
    QVBoxLayout,
    QWidget,
    ensure_qapp,
    fit_window,
)

from PySide6.QtCore import QObject, QThread, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QKeySequence, QShortcut, QTextCursor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QLineEdit,
    QProgressBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
)

from ..core.config import load_config
from ..core.engine import ReconEngine
from ..core.errors import (
    AuthorizationError,
    BudgetExceeded,
    BudgetPreflightError,
    ScopeViolation,
    StageCancelled,
    ToolUnavailable,
)
from ..core.model import (
    ACTIVE_STAGES,
    CATEGORIES,
    STAGE_LABELS,
    STAGES,
    Finding,
    RateConfig,
    Target,
    utc_now,
)
from ..core.safety import stage_requires_authorization, target_is_authorized
from ..core.storage import SessionStore
from ..modules.passive.dork import dork_skeletons
from ..report.markdown import build_report

NOTES_CATEGORIES = {
    "page_comment",
    "html_comment",
    "js_comment",
    "dev_marker",
    "meta_info",
    "hidden_field",
    "data_attr",
    "inline_config",
    "header_note",
}
CATEGORY_ORDER = {c: i for i, c in enumerate(CATEGORIES)}
AUTO_AUTH_NOTE = "提交目标即确认已获测试授权（界面简化模式）"
QUICK_AUTH_NOTE = "快速开始：提交 URL 即确认已获测试授权"
QUICK_WEB_STAGES = ["active", "fingerprint", "js_analysis", "notes"]
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
CONF_RANK = {"low": 0, "medium": 1, "high": 2}

SOURCE_LABELS = {
    "crtsh": "CT 日志",
    "wayback": "Wayback",
    "whois_lookup": "WHOIS",
    "ptr_lookup": "PTR",
    "dns_records": "DNS 查询",
    "subdomain_brute": "字典枚举",
    "takeover_hints": "接管线索",
    "http_probe": "HTTP 探测",
    "tls_cert": "证书 SAN",
    "robots": "robots.txt",
    "sitemap": "sitemap",
    "dirsearch": "dirsearch",
    "ffuf": "ffuf",
    "builtin_dir_enum": "内置降级",
    "endpoint_extractor": "JS 提取",
    "secret_patterns": "JS 密钥",
    "sourcemap_check": "Source Map",
    "tech": "技术指纹",
    "waf": "WAF",
    "html_comment_extractor": "HTML 注释",
    "js_comment_extractor": "JS 注释",
    "meta_extractor": "Meta",
    "hidden_field_extractor": "隐藏字段",
    "data_attr_extractor": "data 属性",
    "inline_config_extractor": "内联配置",
    "header_note_extractor": "响应头备注",
    "error_leak_extractor": "错误页",
    "sensitive_pattern_matcher": "敏感模式",
    "sensitive_file_probe": "敏感文件",
    "subfinder": "subfinder",
    "amass": "amass",
    "httpx": "httpx",
    "whatweb": "whatweb",
    "wafw00f": "wafw00f",
    "gau": "gau",
    "katana": "katana",
    "naabu": "naabu",
}

EXTRA_QSS = f"""
QFrame#topBar {{ background: #111b2e; border-bottom: 1px solid #2b3d5c; }}
QFrame#bottomBar {{ background: #111b2e; border-top: 1px solid #2b3d5c; }}
QLabel[role="panelTitle"] {{ color: #f0c674; font-weight: bold; }}
QLabel[role="fieldLabel"] {{ color: #f0c674; }}
QLabel[role="hint"] {{ color: #7f93b0; }}
QLabel[role="warning"] {{ color: #ffb86c; }}
QLabel[role="topLine"] {{ color: #d8e1ef; }}
QLabel[role="dialogTitle"] {{ color: #f0c674; font-weight: bold; }}
QLabel[role="statusBar"] {{ color: #9fb2ce; }}
QLabel[role="notice"] {{ color: #f0c674; }}
QLabel[role="viewBox"] {{
    background: #0b1424; border: 1px solid #22324d; border-radius: 6px;
    padding: 6px; color: #d8e1ef;
}}
QPushButton[variant="primary"] {{ background: #1f4a78; border: 1px solid #4f8bd6; color: #ffffff; font-weight: bold; }}
QPushButton[variant="primary"]:hover {{ background: #2a5e97; }}
QPushButton[variant="warning"] {{ background: #5a3a1e; border: 1px solid #c8873a; color: #ffe2be; }}
QPushButton[variant="warning"]:hover {{ background: #734a25; }}
QPushButton[variant="error"] {{ background: #5a2028; border: 1px solid #c65a68; color: #ffdde1; }}
QPushButton[variant="error"]:hover {{ background: #6d2831; }}
QPushButton[variant="default"] {{ background: #172a47; border: 1px solid #334b70; color: #d8e1ef; }}
QPushButton[variant="default"]:hover {{ background: #21395f; border-color: #5b83bb; }}
QTableWidget {{ background: #0b1424; alternate-background-color: #0f1a2e; }}
QTableWidget::item:hover {{ background: #17263f; }}
QTabWidget::tab-bar {{ alignment: left; }}
"""


def _source_label(module: str) -> str:
    return SOURCE_LABELS.get(module, module)


def _tag_value(finding: Finding, prefix: str, default: str = "-") -> str:
    for tag in finding.tags:
        if tag.startswith(prefix):
            return tag.split("=", 1)[1] if "=" in tag else tag
    return default


def _one_line(text: str, limit: int = 120) -> str:
    line = " ".join((text or "").split())
    return line if len(line) <= limit else line[: limit - 1] + "…"


def _human_elapsed(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    return f"{seconds // 60}m{seconds % 60:02d}s"


def _budget_limit_text(limit: int) -> str:
    return "无限制" if int(limit) <= 0 else str(limit)


def _export_base_dir() -> Path:
    override = os.environ.get("CLAUD_TOOLBOX_EXPORT_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.cwd()


class _Text:
    """轻量文本缓冲，兼容原 Rich Text 的 append 用法。"""

    def __init__(self, text: str = "", style: str = "") -> None:
        self.plain = str(text)

    def append(self, text: str, style: str = "") -> "_Text":
        self.plain += str(text)
        return self


class _DisabledMixin:
    @property
    def disabled(self) -> bool:
        return not self.isEnabled()

    @disabled.setter
    def disabled(self, value: bool) -> None:
        self.setEnabled(not bool(value))

    @property
    def tooltip(self) -> str:
        return self.toolTip()

    @tooltip.setter
    def tooltip(self, value: str | None) -> None:
        self.setToolTip(str(value) if value else "")


class QtButton(_DisabledMixin, QPushButton):
    def __init__(self, text: str, id: str | None = None, variant: str = "default") -> None:
        super().__init__(text)
        self.id = id or ""
        self.setObjectName(self.id)
        self.setProperty("variant", variant)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def press(self) -> None:
        self.click()


class QtStatic(QLabel):
    def __init__(self, text: str = "", id: str | None = None, role: str | None = None, wrap: bool = True) -> None:
        super().__init__()
        self.id = id or ""
        self.setObjectName(self.id)
        if role:
            self.setProperty("role", role)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setWordWrap(wrap)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.update(text)

    def update(self, value: Any) -> None:  # noqa: A003 - Textual-like API
        if hasattr(value, "plain"):
            self.setText(str(value.plain))
        else:
            self.setText(str(value))

    def render_text(self) -> str:
        return self.text()


class QtInput(QLineEdit):
    def __init__(self, value: str = "", placeholder: str = "", id: str | None = None) -> None:
        super().__init__()
        self.id = id or ""
        self.setObjectName(self.id)
        self.setPlaceholderText(placeholder)
        self.setText(str(value))
        self.on_change = None
        self.on_submit = None
        self.textChanged.connect(self._changed)
        self.returnPressed.connect(self._submitted)

    @property
    def value(self) -> str:
        return self.text()

    @value.setter
    def value(self, value: Any) -> None:
        text = "" if value is None else str(value)
        if self.text() != text:
            self.setText(text)

    def _changed(self, _text: str) -> None:
        if self.on_change is not None:
            self.on_change(self.id)

    def _submitted(self) -> None:
        if self.on_submit is not None:
            self.on_submit(self.id)


class QtTextArea(QPlainTextEdit):
    def __init__(self, text: str = "", id: str | None = None, read_only: bool = False, height: int | None = None) -> None:
        super().__init__()
        self.id = id or ""
        self.setObjectName(self.id)
        self.setReadOnly(read_only)
        if height:
            self.setFixedHeight(height)
        self.load_text(text)

    def load_text(self, text: str) -> None:
        if self.toPlainText() != str(text):
            self.setPlainText(str(text))

    @property
    def text(self) -> str:  # type: ignore[override]
        return self.toPlainText()


class QtCheckbox(_DisabledMixin, QCheckBox):
    def __init__(self, text: str, value: bool = False, id: str | None = None) -> None:
        super().__init__(text)
        self.id = id or ""
        self.setObjectName(self.id)
        self.setChecked(bool(value))
        self.on_change = None
        self.toggled.connect(self._changed)

    @property
    def value(self) -> bool:
        return self.isChecked()

    @value.setter
    def value(self, value: bool) -> None:
        self.setChecked(bool(value))

    def _changed(self, checked: bool) -> None:
        if self.on_change is not None:
            self.on_change(self.id, checked)


class QtSelect(QComboBox):
    NULL = None

    def __init__(
        self,
        options: list[tuple[str, Any]] | None = None,
        value: Any = None,
        allow_blank: bool = False,
        id: str | None = None,
        prompt: str | None = None,
    ) -> None:
        super().__init__()
        self.id = id or ""
        self.setObjectName(self.id)
        self._allow_blank = allow_blank
        self._prompt = prompt
        self.on_change = None
        self.set_options(options or [], prompt=prompt, allow_blank=allow_blank)
        if value is not None:
            self.value = value
        self.currentIndexChanged.connect(self._changed)

    @property
    def value(self) -> Any:
        if self.currentIndex() < 0:
            return None
        return self.currentData()

    @value.setter
    def value(self, value: Any) -> None:
        idx = self.findData(value)
        if idx >= 0:
            self.setCurrentIndex(idx)
        elif value is None and self._allow_blank:
            self.setCurrentIndex(0)
        else:
            self.setCurrentIndex(-1)

    def set_options(
        self,
        options: list[tuple[str, Any]],
        prompt: str | None = None,
        allow_blank: bool | None = None,
    ) -> None:
        if allow_blank is not None:
            self._allow_blank = allow_blank
        if prompt is not None:
            self._prompt = prompt
        self.blockSignals(True)
        try:
            self.clear()
            if self._allow_blank:
                self.addItem(self._prompt or "—", None)
            for label, value in options:
                self.addItem(str(label), value)
        finally:
            self.blockSignals(False)

    def _changed(self, _index: int) -> None:
        if self.on_change is not None:
            self.on_change(self.id, self.value)


class QtProgress(QProgressBar):
    def __init__(self, total: int = 8, id: str | None = None) -> None:
        super().__init__()
        self.id = id or ""
        self.setObjectName(self.id)
        self.setRange(0, total)
        self.setTextVisible(False)
        self.setFixedWidth(140)

    @property
    def progress(self) -> int:
        return self.value()

    @progress.setter
    def progress(self, value: int) -> None:
        self.setValue(int(value))


class QtTable(QTableWidget):
    def __init__(self, columns: list[str], id: str | None = None) -> None:
        super().__init__(0, len(columns))
        self.id = id or ""
        self.setObjectName(self.id)
        self.setHorizontalHeaderLabels(columns)
        self.verticalHeader().setVisible(False)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setAlternatingRowColors(True)
        self.horizontalHeader().setStretchLastSection(True)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.keys: list[str] = []
        self.on_row_selected = None
        self.on_row_activated = None
        self.cellClicked.connect(self._clicked)
        self.cellDoubleClicked.connect(self._activated)

    def clear(self, columns: bool = False) -> None:  # noqa: A003
        self.blockSignals(True)
        try:
            self.setRowCount(0)
            self.keys = []
        finally:
            self.blockSignals(False)

    def add_row(self, *cells: Any, key: Any = None) -> None:
        row = self.rowCount()
        self.insertRow(row)
        self.keys.append(str(key) if key is not None else str(row))
        for col, value in enumerate(cells):
            text = str(value)
            item = QTableWidgetItem(text)
            item.setToolTip(text)
            self.setItem(row, col, item)

    @property
    def row_count(self) -> int:
        return self.rowCount()

    def move_cursor(self, row: int = 0) -> None:
        if 0 <= row < self.rowCount():
            self.selectRow(row)

    def _clicked(self, row: int, _col: int) -> None:
        self.select_row(row)

    def _activated(self, row: int, _col: int) -> None:
        self.select_row(row)

    def select_row(self, row: int) -> None:
        if not (0 <= row < self.rowCount()):
            return
        self.selectRow(row)
        if self.on_row_selected is not None:
            self.on_row_selected(row)

    def selected_key(self) -> str | None:
        row = self.currentRow()
        if 0 <= row < len(self.keys):
            return self.keys[row]
        return None


class QtTabs(QTabWidget):
    def __init__(self, id: str | None = None) -> None:
        super().__init__()
        self.id = id or ""
        self.setObjectName(self.id)
        self._ids: list[str] = []

    def add_tab(self, widget: QWidget, title: str, id: str | None = None) -> None:
        self._ids.append(id or "")
        self.addTab(widget, title)

    @property
    def active(self) -> str:
        idx = self.currentIndex()
        return self._ids[idx] if 0 <= idx < len(self._ids) else ""

    @active.setter
    def active(self, tab_id: str) -> None:
        if tab_id in self._ids:
            self.setCurrentIndex(self._ids.index(tab_id))


@dataclass
class ConfirmScreen:
    dialog_title: str
    dialog_body: str
    confirm_label: str = "确认"
    cancel_label: str = "取消"
    confirm_variant: str = "primary"


@dataclass
class PromptScreen:
    dialog_title: str
    dialog_body: str
    value: str = ""
    confirm_label: str = "确认"


@dataclass
class DorkScreen:
    domain: str
    dorks: list[str]


class _MainInvoker(QObject):
    call = Signal(object)


def _scroll_page(layout_widget: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setWidget(layout_widget)
    return scroll


def _labeled(label_text: str, widget: QWidget, role: str = "fieldLabel") -> QWidget:
    box = QWidget()
    lay = QVBoxLayout(box)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(2)
    label = QLabel(label_text)
    label.setProperty("role", role)
    label.setWordWrap(True)
    lay.addWidget(label)
    lay.addWidget(widget)
    return box


class ReconGuiApp(QMainWindow):
    """授权 Web 信息侦察编排与证据聚合 Qt 6 桌面应用。"""

    def __init__(
        self,
        engine: ReconEngine | None = None,
        *,
        resume: bool = False,
        config_path: str | None = None,
    ) -> None:
        self._qapp = ensure_qapp("recon-tui")
        super().__init__()
        if engine is None:
            cfg = load_config(config_path)
            engine = ReconEngine(cfg, SessionStore(cfg.session_dir))
        self.engine = engine
        self.return_code = 0
        self._resume = resume
        self._widgets: dict[str, QWidget] = {}
        self._targets: dict[str, Target] = {}
        self._stage_running = False
        self._current_worker_stage: str | None = None
        self._stage_started = 0.0
        self._selected_id: str | None = None
        self._selected_secret_id: str | None = None
        self._selected_sensitive_id: str | None = None
        self._full_display: dict[str, Any] | None = None
        self._sequence: list[str] = []
        self._quick_sequence = False
        self._budget_increment = self.engine.cfg.max_total_requests
        self._form_target_id: str | None = None
        self._suspend_events = 0
        self._app_closing = False
        self._initialized = False
        self._last_log_count = 0
        self._raw_selected_value: str | None = None
        self._last_action = "就绪 · 粘贴 URL 回车即可开始"
        self._finding_map: dict[str, Finding] = {}
        self._dialog: QDialog | None = None
        self._dialog_accept: QPushButton | None = None
        self._dialog_reject: QPushButton | None = None
        self._dialog_input: QLineEdit | None = None
        self._dialog_title = ""
        self._dialog_body = ""
        self._prompt_value: str | None = None
        self._notify_message = ""
        self._notify_timer: QTimer | None = None
        self._invoker = _MainInvoker()
        self._invoker.call.connect(self._run_invoked, Qt.ConnectionType.QueuedConnection)
        self._worker_thread: threading.Thread | None = None

        self.setWindowTitle("recon-tui — 授权 Web 信息侦察编排与证据聚合")
        fit_window(self, 1640, 960)
        self.setMinimumSize(1000, 640)
        self._build_ui()
        self._font_scale = FontScale(self._qapp, self, accent="#f0c674", extra=EXTRA_QSS)
        self._wire_events()
        self._setup_shortcuts()
        self._on_mounted()
        self._tick_timer = QTimer(self)
        self._tick_timer.timeout.connect(self._tick)
        self._tick_timer.start(500)

    # -------------------------------------------------------------- Qt shims
    def query_one(self, selector: str, _type: Any = None) -> QWidget:
        key = selector.lstrip("#")
        return self._widgets[key]

    def _reg(self, widget: QWidget, id: str) -> QWidget:
        widget.id = id  # type: ignore[attr-defined]
        widget.setObjectName(id)
        self._widgets[id] = widget
        return widget

    def _label(self, text: str, role: str = "fieldLabel", id: str | None = None, wrap: bool = True) -> QtStatic:
        label = QtStatic(text, id=id, role=role, wrap=wrap)
        if id:
            self._widgets[id] = label
        return label

    def _button(self, text: str, id: str, variant: str = "default") -> QtButton:
        btn = QtButton(text, id, variant)
        return self._reg(btn, id)  # type: ignore[return-value]

    def _input(self, id: str, value: str = "", placeholder: str = "") -> QtInput:
        widget = QtInput(value=value, placeholder=placeholder, id=id)
        return self._reg(widget, id)  # type: ignore[return-value]

    def _textarea(self, id: str, text: str = "", read_only: bool = False, height: int | None = None) -> QtTextArea:
        widget = QtTextArea(text=text, id=id, read_only=read_only, height=height)
        return self._reg(widget, id)  # type: ignore[return-value]

    def _checkbox(self, text: str, id: str, value: bool = False) -> QtCheckbox:
        widget = QtCheckbox(text, value=value, id=id)
        return self._reg(widget, id)  # type: ignore[return-value]

    def _select(self, id: str, options: list[tuple[str, Any]] | None = None, value: Any = None,
                allow_blank: bool = False, prompt: str | None = None) -> QtSelect:
        widget = QtSelect(options=options or [], value=value, allow_blank=allow_blank, id=id, prompt=prompt)
        return self._reg(widget, id)  # type: ignore[return-value]

    def _table(self, id: str, columns: list[str]) -> QtTable:
        table = QtTable(columns, id=id)
        table.on_row_selected = lambda row, t=table: self._handle_table_row(t, row)
        return self._reg(table, id)  # type: ignore[return-value]

    def _tabs(self, id: str) -> QtTabs:
        tabs = QtTabs(id=id)
        return self._reg(tabs, id)  # type: ignore[return-value]

    def _button_row(self, *buttons: QWidget) -> QWidget:
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        for btn in buttons:
            lay.addWidget(btn)
        return row

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_top_bar())
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_left_tabs())
        splitter.addWidget(self._build_center_tabs())
        splitter.addWidget(self._build_right_tabs())
        splitter.setStretchFactor(0, 23)
        splitter.setStretchFactor(1, 45)
        splitter.setStretchFactor(2, 32)
        splitter.setSizes([360, 680, 500])
        root.addWidget(splitter, 1)
        root.addWidget(self._build_bottom_bar())

    def _build_top_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("topBar")
        lay = QVBoxLayout(bar)
        lay.setContentsMargins(8, 5, 8, 5)
        lay.setSpacing(4)
        line1 = QtStatic("recon-tui · 未选择目标", id="top-line1", role="topLine", wrap=False)
        self._reg(line1, "top-line1")
        lay.addWidget(line1)
        row = QHBoxLayout()
        row.setSpacing(8)
        progress = QtProgress(total=len(STAGES), id="stage-progress")
        self._reg(progress, "stage-progress")
        row.addWidget(progress)
        labels = QtStatic(" → ".join(STAGES), id="stage-labels", role="hint", wrap=False)
        self._reg(labels, "stage-labels")
        row.addWidget(labels, 1)
        lay.addLayout(row)
        return bar

    def _build_bottom_bar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("bottomBar")
        lay = QVBoxLayout(bar)
        lay.setContentsMargins(8, 3, 8, 3)
        lay.setSpacing(2)
        self._notice_label = self._label("", role="notice", id="notice-label", wrap=False)
        self._notice_label.hide()
        lay.addWidget(self._notice_label)
        status = QtStatic("就绪 · 仅限授权测试", id="status-bar", role="statusBar", wrap=False)
        self._reg(status, "status-bar")
        lay.addWidget(status)
        return bar

    def _build_left_tabs(self) -> QWidget:
        tabs = self._tabs("left-tabs")
        tabs.add_tab(self._build_target_page(), "目标与范围", "left-target-tab")
        tabs.add_tab(self._build_stage_page(), "阶段控制", "left-stage-tab")
        tabs.add_tab(self._build_blocked_page(), "被拒绝请求", "left-blocked-tab")
        return tabs

    def _build_target_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(5)
        lay.addWidget(self._label("目标与范围", role="panelTitle"))
        lay.addWidget(self._label("快速开始", role="panelTitle"))
        lay.addWidget(self._input("quick-url", placeholder="粘贴 URL，例如 https://example.com，回车或点击直接开始"))
        lay.addWidget(self._button_row(self._button("直接开始", "btn-quick-start", "primary")))
        lay.addWidget(self._label(
            "提交即确认你有权测试该 URL。自动运行 active → fingerprint → js_analysis → notes，"
            "范围自动取 URL 主机；可随时 Esc 中止。", role="hint"))

        lay.addWidget(self._label("手动设置目标", role="fieldLabel"))
        lay.addWidget(self._select("target-select", allow_blank=True, prompt="选择已有目标"))
        lay.addWidget(self._input("target-name", placeholder="目标名称，例如 客户生产站"))
        lay.addWidget(self._input("target-domain", placeholder="主域名，例如 example.com"))
        lay.addWidget(self._button_row(
            self._button("添加目标", "btn-add-target", "primary"),
            self._button("保存目标", "btn-save-target"),
            self._button("新建", "btn-new-target"),
        ))
        lay.addWidget(self._button_row(
            self._button("Dork", "btn-dorks"),
            self._button("恢复会话", "btn-resume"),
        ))
        lay.addWidget(_labeled("目标 URL（每行一个，可留空）", self._textarea("target-urls", height=56)))
        lay.addWidget(_labeled("in_scope（每行一个：域名、*.域名、CIDR、URL 前缀）", self._textarea("in-scope", height=56)))
        lay.addWidget(_labeled("out_of_scope（每行一个，优先级高于 in_scope）", self._textarea("out-of-scope", height=56)))
        lay.addWidget(_labeled("目标备注", self._textarea("target-notes", height=48)))
        lay.addWidget(self._label("范围、速率与预算仍是硬限制；仅支持 GET/HEAD，不发送漏洞 payload。", role="hint"))

        lay.addWidget(self._label("速率与预算", role="panelTitle"))
        rate_fields = [
            ("max_rps", "rate-max-rps", "5"),
            ("per_host_rps", "rate-per-host", "5"),
            ("max_total_requests（0=无限制）", "rate-max-total", "0"),
            ("max_concurrency", "rate-max-concurrency", "10"),
            ("request_timeout(s)", "rate-timeout", "10"),
            ("max_depth", "rate-max-depth", "3"),
        ]
        for name, wid, default in rate_fields:
            row = QHBoxLayout()
            row.setSpacing(4)
            name_label = self._label(name, role="hint", wrap=False)
            name_label.setFixedWidth(130)
            row.addWidget(name_label)
            row.addWidget(self._input(wid, value=default), 1)
            lay.addLayout(row)
        lay.addWidget(_labeled("user_agent", self._input("rate-user-agent", value="recon-tui/0.1 (authorized-security-test)")))
        lay.addWidget(self._button("应用速率配置", "btn-apply-rate", "primary"))
        lay.addWidget(self._label("配置与字典路径：~/.recon-tui/config.yaml；规则覆盖：~/.recon-tui/rules/", role="hint"))
        lay.addStretch(1)
        return _scroll_page(page)

    def _build_stage_page(self) -> QWidget:
        engine = self.engine
        target = engine.target
        auth = bool(target and target.authorized and (target.authorization_note or "").strip())
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(4)
        lay.addWidget(self._label("阶段控制", role="panelTitle"))
        lay.addWidget(self._label("阶段按 passive → … → port_scan 顺序执行；选定目标后按钮可用。", role="hint"))
        for stage in STAGES:
            checked = stage != "port_scan"
            row = QHBoxLayout()
            row.setSpacing(4)
            cb = self._checkbox(STAGE_LABELS.get(stage, stage), f"stage-{stage}", value=checked)
            row.addWidget(cb, 1)
            btn = self._button("运行", f"btn-run-{stage}", "primary" if stage == "passive" else "default")
            btn.disabled = target is None or (stage in ACTIVE_STAGES and not auth)
            if stage in ACTIVE_STAGES and not auth:
                btn.tooltip = "需要授权确认"
            row.addWidget(btn)
            lay.addLayout(row)
        run_all = self._button("运行所选", "btn-run-all", "primary")
        run_all.disabled = target is None
        abort = self._button("中止", "btn-abort", "error")
        abort.disabled = True
        lay.addWidget(self._button_row(run_all, abort))
        lay.addWidget(self._label("Esc 可中止当前阶段；已完成发现保留，重新执行时跳过已完成路径。", role="hint"))
        lay.addWidget(self._checkbox("敏感文件探测（会再次确认）", "chk-sensitive-probe"))
        sensitive_btn = self._button("执行备注阶段 + 敏感文件探测", "btn-sensitive-only")
        sensitive_btn.disabled = True
        lay.addWidget(sensitive_btn)

        lay.addWidget(self._label("阶段设置", role="panelTitle"))
        lay.addWidget(self._checkbox("增强模式（允许已启用的外部适配器）", "chk-enhance-mode"))
        lay.addWidget(self._label("目录发现工具", role="fieldLabel"))
        dir_adapter = engine.adapters.get("dirsearch")
        ffuf_adapter = engine.adapters.get("ffuf")
        dir_ok = bool(dir_adapter and dir_adapter.available())
        ffuf_ok = bool(ffuf_adapter and ffuf_adapter.available())
        options = [
            ("dirsearch（默认）" if dir_ok else "dirsearch（不可用）", "dirsearch"),
            ("ffuf（可选）" if ffuf_ok else "ffuf（不可用）", "ffuf"),
            ("内置降级模式", "builtin"),
        ]
        current_tool = str(engine.options.get("directory_tool") or "dirsearch")
        self._select("dir-tool-select", options, value=current_tool)
        lay.addWidget(self._widgets["dir-tool-select"])
        fallback = self._button("切换到内置降级", "btn-switch-fallback")
        fallback.disabled = dir_ok
        lay.addWidget(fallback)
        if not dir_ok:
            hint = self._label(
                "dirsearch 不可用，请检查安装或使用 --fallback-dir 切换到内置字典模式。"
                "在确认切换前不会自动降级。", role="warning", id="dirsearch-hint")
        else:
            hint = self._label("目录发现默认工具 dirsearch 可用。", role="hint", id="dirsearch-hint")
        lay.addWidget(hint)
        lay.addWidget(self._label("外部增强适配器（按阶段执行时逐条显示命令并确认）", role="fieldLabel"))
        for adapter in engine.adapters.all():
            if adapter.id in {"dirsearch", "ffuf"}:
                continue
            state = "可用" if adapter.available() else "不可用"
            cb = self._checkbox(f"{adapter.id}（{state}）", f"chk-adapter-{adapter.id}")
            if not adapter.available():
                cb.disabled = True
            if adapter.stage in ACTIVE_STAGES and not auth:
                cb.disabled = True
            lay.addWidget(cb)
            if not adapter.available():
                lay.addWidget(self._label("  " + adapter.install_hint, role="hint"))
        lay.addStretch(1)
        return _scroll_page(page)

    def _build_blocked_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addWidget(self._label("被拒绝请求", role="panelTitle"))
        lay.addWidget(self._label("所有未通过 ScopeChecker 的请求（含重定向目标）都会列在这里。", role="hint"))
        lay.addWidget(self._label("blocked_requests: 0", id="blocked-summary"))
        lay.addWidget(self._table("blocked-table", ["URL", "原因", "阶段", "时间"]), 1)
        return page

    def _build_center_tabs(self) -> QWidget:
        tabs = self._tabs("center-tabs")
        tabs.add_tab(self._build_overview_page(), "发现总览", "center-overview-tab")
        tabs.add_tab(self._build_domains_page(), "域名与 DNS", "center-domains-tab")
        tabs.add_tab(self._build_services_page(), "存活服务", "center-services-tab")
        tabs.add_tab(self._build_paths_page(), "路径与端点", "center-paths-tab")
        tabs.add_tab(self._build_tech_page(), "技术与备注", "center-tech-tab")
        tabs.add_tab(self._build_error_page(), "错误页泄露", "center-errors-tab")
        return tabs

    def _build_overview_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(5)
        filters = QHBoxLayout()
        filters.setSpacing(4)
        cat_opts = [("类别: 全部", "all")] + [(c, c) for c in CATEGORIES]
        src_opts = [("来源: 全部", "all")] + [(s, s) for s in (
            "crtsh", "wayback", "whois_lookup", "ptr_lookup", "dns_records", "subdomain_brute",
            "takeover_hints", "http_probe", "tls_cert", "robots", "sitemap", "dirsearch", "ffuf",
            "builtin_dir_enum", "endpoint_extractor", "secret_patterns", "sourcemap_check", "tech",
            "waf", "html_comment_extractor", "js_comment_extractor", "meta_extractor",
            "hidden_field_extractor", "data_attr_extractor", "inline_config_extractor",
            "header_note_extractor", "error_leak_extractor", "sensitive_pattern_matcher",
            "sensitive_file_probe", "subfinder", "amass", "httpx", "whatweb", "wafw00f", "gau",
            "katana", "naabu",
        )]
        for wid, opts in (
            ("filter-category", cat_opts),
            ("filter-source", src_opts),
            ("filter-confidence", [("置信度: 全部", "all"), ("high", "high"), ("medium", "medium"), ("low", "low")]),
            ("filter-severity", [("严重度: 全部", "all"), ("high", "high"), ("medium", "medium"), ("low", "low"), ("info", "info")]),
        ):
            select = self._select(wid, opts, value="all")
            filters.addWidget(select, 1)
        lay.addLayout(filters)
        lay.addWidget(self._input("filter-search", placeholder="搜索标题/摘要/标签（全局过滤）"))
        lay.addWidget(self._table("overview-table", ["类别", "标题", "来源", "置信度", "严重度", "摘要"]), 1)
        selected = QtStatic("选择一条 Finding 查看 detail / evidence / reproduce_cmd", id="overview-selected", role="viewBox")
        selected.setMinimumHeight(70)
        selected.setMaximumHeight(140)
        self._reg(selected, "overview-selected")
        lay.addWidget(selected)
        summary = self._label("", role="hint", id="overview-summary")
        lay.addWidget(summary)
        return page

    def _build_domains_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(4)
        lay.addWidget(self._label("域名与 DNS", role="panelTitle"))
        lay.addWidget(self._label("", id="domains-summary"))
        lay.addWidget(self._table("domains-table", ["子域名/主机", "来源", "置信度", "证据"]), 1)
        lay.addWidget(self._label("DNS 记录", role="fieldLabel"))
        lay.addWidget(self._table("dns-table", ["记录", "主机", "值", "来源"]), 1)
        return page

    def _build_services_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(4)
        lay.addWidget(self._label("存活服务", role="panelTitle"))
        lay.addWidget(self._table("services-table", ["URL", "状态码", "标题", "Server", "X-Powered", "置信度"]), 1)
        lay.addWidget(self._label("TLS 证书", role="fieldLabel"))
        lay.addWidget(self._table("tls-table", ["主机", "Subject", "Issuer", "剩余", "严重度"]), 1)
        lay.addWidget(self._label("重定向链", role="fieldLabel"))
        lay.addWidget(self._label("（无重定向链）", id="redirect-chain", role="hint"))
        return page

    def _build_paths_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(4)
        lay.addWidget(self._label("路径、端点与历史 URL", role="panelTitle"))
        lay.addWidget(self._label("", id="paths-summary", role="hint"))
        lay.addWidget(self._table("paths-table", ["URL", "状态码", "长度", "来源", "置信度", "类型"]), 1)
        return page

    def _build_tech_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(4, 4, 4, 4)
        tech_tabs = self._tabs("tech-tabs")
        # 技术栈与密钥
        stack = QWidget()
        sl = QVBoxLayout(stack)
        sl.setContentsMargins(4, 4, 4, 4)
        sl.setSpacing(4)
        sl.addWidget(self._label("技术栈与 WAF（静态指纹；WAF 不做绕过）", role="fieldLabel"))
        sl.addWidget(self._table("tech-table", ["类型", "名称", "置信度", "严重度", "证据"]), 1)
        sl.addWidget(self._label("JS 密钥匹配（仅模式匹配，默认脱敏；不验证有效性）", role="fieldLabel"))
        sl.addWidget(self._table("secret-table", ["密钥模式", "脱敏值", "来源", "置信度", "严重度"]), 1)
        secret_btn = self._button("查看完整（二次确认）", "btn-secret-full", "warning")
        secret_btn.disabled = True
        sl.addWidget(self._button_row(secret_btn))
        sl.addWidget(self._label("选择密钥行后可查看完整值；完整值不会写入报告/会话。", id="secret-status", role="hint"))
        tech_tabs.add_tab(stack, "技术栈与密钥", "tech-stack-tab")
        # 页面备注
        notes = QWidget()
        nl = QVBoxLayout(notes)
        nl.setContentsMargins(4, 4, 4, 4)
        nl.setSpacing(4)
        nl.addWidget(self._table("notes-table", ["类别", "来源", "摘要", "置信度", "次数"]), 1)
        notes_view = QtStatic("选择一条备注查看完整内容与出现位置", id="notes-view", role="viewBox")
        notes_view.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self._reg(notes_view, "notes-view")
        nl.addWidget(_scroll_page(notes_view), 1)
        tech_tabs.add_tab(notes, "页面备注", "notes-page-tab")
        # 敏感模式
        sensitive = QWidget()
        senl = QVBoxLayout(sensitive)
        senl.setContentsMargins(4, 4, 4, 4)
        senl.setSpacing(4)
        senl.addWidget(self._table("sensitive-table", ["模式类型", "脱敏值", "来源", "置信度", "次数"]), 1)
        sens_btn = self._button("查看完整（二次确认）", "btn-sensitive-full", "warning")
        sens_btn.disabled = True
        senl.addWidget(self._button_row(sens_btn))
        senl.addWidget(self._label("匹配结果默认脱敏；完整值仅在本地查看，勿外传。", id="sensitive-status", role="hint"))
        sens_full = QtStatic("", id="sensitive-full-display", role="viewBox")
        self._reg(sens_full, "sensitive-full-display")
        senl.addWidget(_scroll_page(sens_full), 1)
        tech_tabs.add_tab(sensitive, "敏感模式", "sensitive-tab")
        lay.addWidget(tech_tabs, 1)
        return page

    def _build_error_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.setSpacing(4)
        lay.addWidget(self._label("错误页泄露", role="panelTitle"))
        lay.addWidget(self._label("仅分析已返回的 4xx/5xx 响应；只保留匹配片段，不主动触发错误。", role="hint"))
        lay.addWidget(self._label("", id="errors-summary"))
        lay.addWidget(self._table("errors-table", ["错误类型", "严重度", "来源/位置", "置信度", "匹配片段", "次数"]), 1)
        return page

    def _build_right_tabs(self) -> QWidget:
        tabs = self._tabs("right-tabs")
        detail = QWidget()
        dl = QVBoxLayout(detail)
        dl.setContentsMargins(6, 6, 6, 6)
        dl.setSpacing(4)
        detail_btn = self._button("查看完整（二次确认）", "btn-detail-full", "warning")
        detail_btn.disabled = True
        dl.addWidget(self._button_row(detail_btn))
        detail_view = QtStatic("未选择 Finding", id="detail-view", role="viewBox")
        detail_view.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self._reg(detail_view, "detail-view")
        dl.addWidget(_scroll_page(detail_view), 1)
        tabs.add_tab(detail, "发现详情", "right-detail-tab")

        raw = QWidget()
        rl = QVBoxLayout(raw)
        rl.setContentsMargins(6, 6, 6, 6)
        rl.setSpacing(4)
        raw_row = QHBoxLayout()
        raw_row.setSpacing(4)
        raw_select = self._select("raw-select", allow_blank=True, prompt="暂无原始输出")
        raw_row.addWidget(raw_select, 1)
        raw_row.addWidget(self._input("raw-search", placeholder="在当前原始输出中搜索…"), 1)
        raw_row.addWidget(self._button("查找", "btn-raw-search"))
        rl.addLayout(raw_row)
        rl.addWidget(self._label("原始输出为只读；Set-Cookie 值等敏感内容在入库前已脱敏。", id="raw-status", role="hint"))
        rl.addWidget(self._textarea("raw-text", read_only=True), 1)
        tabs.add_tab(raw, "原始输出", "right-raw-tab")

        log = QWidget()
        ll = QVBoxLayout(log)
        ll.setContentsMargins(6, 6, 6, 6)
        ll.setSpacing(4)
        ll.addWidget(self._label("运行日志", role="panelTitle"))
        ll.addWidget(self._label("阶段执行、速率限制暂停、超时、错误与降级提示。", role="hint"))
        ll.addWidget(self._table("log-table", ["时间", "级别", "消息"]), 1)
        tabs.add_tab(log, "运行日志", "right-log-tab")

        report = QWidget()
        rpl = QVBoxLayout(report)
        rpl.setContentsMargins(6, 6, 6, 6)
        rpl.setSpacing(4)
        rpl.addWidget(self._button_row(
            self._button("复制", "btn-report-copy"),
            self._button("导出（脱敏）", "btn-report-export", "primary"),
            self._button("导出完整（需确认）", "btn-report-export-full", "warning"),
        ))
        rpl.addWidget(self._label("Markdown 报告预览（默认脱敏）；导出路径由用户确认后写入。", id="report-status", role="hint"))
        rpl.addWidget(self._textarea("report-text", read_only=True), 1)
        tabs.add_tab(report, "报告预览", "right-report-tab")
        return tabs

    def _wire_events(self) -> None:
        for key, widget in self._widgets.items():
            if isinstance(widget, QtButton):
                widget.clicked.connect(lambda _checked=False, bid=key: self._on_button(bid))
            elif isinstance(widget, QtCheckbox):
                widget.on_change = self._on_checkbox
            elif isinstance(widget, QtSelect):
                widget.on_change = self._on_select_changed
            elif isinstance(widget, QtInput):
                widget.on_change = self._on_input_changed
                widget.on_submit = self._on_input_submitted

    def _setup_shortcuts(self) -> None:
        esc = QShortcut(QKeySequence("Escape"), self)
        esc.setContext(Qt.ShortcutContext.WindowShortcut)
        esc.activated.connect(self.action_escape_action)
        quit_sc = QShortcut(QKeySequence("Ctrl+Q"), self)
        quit_sc.setContext(Qt.ShortcutContext.WindowShortcut)
        quit_sc.activated.connect(self.action_quit_action)

    # -------------------------------------------------------------- lifecycle
    def _on_mounted(self) -> None:
        self._load_rate_fields()
        self._load_targets_from_sessions()
        if self._resume:
            self.engine.load_latest()
        current = self.engine.target
        if current is not None:
            self._targets[current.id] = current
            self._ensure_authorized(current)
            self._fill_target_form(current)
        else:
            self._reset_target_form()
        self._refresh_target_select()
        self._load_rate_fields()
        self._refresh_all()
        self._initialized = True
        if current is None:
            self._last_action = "就绪：粘贴 URL 回车即可开始"
            try:
                self.query_one("#quick-url").setFocus()  # type: ignore[attr-defined]
            except Exception:
                pass
        else:
            self._last_action = f"已载入目标: {current.name or current.primary_domain}"

    def _load_targets_from_sessions(self) -> None:
        try:
            for meta in self.engine.store.list_sessions():
                sid = str(meta.get("session_id") or "")
                data = self.engine.store.load(sid)
                if not data or not isinstance(data.get("target"), dict):
                    continue
                try:
                    target = Target.from_dict(data["target"])
                except Exception:
                    continue
                self._targets[target.id] = target
        except Exception:
            pass
        if self.engine.target is not None:
            self._targets[self.engine.target.id] = self.engine.target

    def run(self) -> int:
        self.show()
        return self._qapp.exec()

    # ---------------------------------------------------------- thread bridge
    def call_from_thread(self, func, *args) -> None:
        if QThread.currentThread() == self.thread():
            func(*args)
            return
        self._invoker.call.emit(lambda: func(*args))

    def _run_invoked(self, func) -> None:
        try:
            func()
        except Exception:
            pass

    def run_worker(self, func, **kwargs) -> None:  # Textual-compatible signature
        self._worker_thread = threading.Thread(target=func, daemon=True)
        self._worker_thread.start()

    def set_timer(self, delay: float, callback) -> None:
        QTimer.singleShot(max(0, int(delay * 1000)), callback)

    def copy_to_clipboard(self, text: str) -> None:
        QApplication.clipboard().setText(str(text))

    def notify(self, message: str, severity: str = "information", timeout: float | None = None) -> None:
        self._notify_message = str(message)
        if severity == "error":
            color = ERR
            prefix = "错误："
        elif severity == "warning":
            color = WARN
            prefix = "提示："
        else:
            color = ACCENT
            prefix = "通知："
        self._notice_label.setStyleSheet(f"color: {color};")
        self._notice_label.setText(prefix + self._notify_message)
        self._notice_label.show()
        if self._notify_timer is not None:
            self._notify_timer.stop()
        self._notify_timer = QTimer(self)
        self._notify_timer.setSingleShot(True)
        self._notify_timer.timeout.connect(self._notice_label.hide)
        self._notify_timer.start(int((timeout or 5) * 1000))

    # ----------------------------------------------------------------- dialogs
    def push_screen(self, screen: Any, callback=None) -> None:
        if isinstance(screen, DorkScreen):
            self._show_dork_dialog(screen)
            return
        self._dialog_title = screen.dialog_title
        self._dialog_body = screen.dialog_body
        dialog = QDialog(self)
        dialog.setModal(True)
        dialog.setWindowTitle(screen.dialog_title)
        dialog.setMinimumWidth(560)
        layout = QVBoxLayout(dialog)
        title = QLabel(screen.dialog_title)
        title.setProperty("role", "dialogTitle")
        title.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(title)
        body = QLabel(screen.dialog_body)
        body.setWordWrap(True)
        body.setTextFormat(Qt.TextFormat.PlainText)
        body.setProperty("role", "viewBox")
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        if isinstance(screen, PromptScreen):
            body.setMinimumHeight(50)
            scroll.setMaximumHeight(160)
        else:
            scroll.setMinimumHeight(120)
            scroll.setMaximumHeight(380)
        layout.addWidget(scroll)
        input_edit: QLineEdit | None = None
        if isinstance(screen, PromptScreen):
            input_edit = QLineEdit(screen.value)
            input_edit.setPlaceholderText("/path/to/report.md")
            layout.addWidget(input_edit)
            self._dialog_input = input_edit
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        reject_btn = QPushButton("取消" if isinstance(screen, PromptScreen) else screen.cancel_label)
        reject_btn.setProperty("variant", "default")
        reject_btn.clicked.connect(dialog.reject)
        buttons.addWidget(reject_btn)
        accept_btn = QPushButton(screen.confirm_label)
        accept_btn.setProperty("variant", "primary" if isinstance(screen, PromptScreen) else screen.confirm_variant)
        buttons.addWidget(accept_btn)
        layout.addLayout(buttons)
        self._dialog = dialog
        self._dialog_accept = accept_btn
        self._dialog_reject = reject_btn
        self._prompt_value = None

        def accept_prompt() -> None:
            if input_edit is not None:
                self._prompt_value = input_edit.text().strip() or None
            dialog.accept()

        if isinstance(screen, PromptScreen):
            accept_btn.clicked.connect(accept_prompt)
            input_edit.returnPressed.connect(accept_prompt)
            input_edit.setFocus()
        else:
            accept_btn.clicked.connect(dialog.accept)

        def finished(result: int) -> None:
            self._dialog = None
            self._dialog_accept = None
            self._dialog_reject = None
            dialog.deleteLater()
            if isinstance(screen, PromptScreen):
                value = self._prompt_value if result == QDialog.DialogCode.Accepted else None
                if callback is not None:
                    callback(value)
            else:
                ok = result == QDialog.DialogCode.Accepted
                if callback is not None:
                    callback(ok)

        dialog.finished.connect(finished)
        dialog.open()

    def accept_dialog(self) -> None:
        if self._dialog_accept is not None:
            self._dialog_accept.click()

    def reject_dialog(self) -> None:
        if self._dialog_reject is not None:
            self._dialog_reject.click()

    def _show_dork_dialog(self, screen: DorkScreen) -> None:
        dialog = QDialog(self)
        dialog.setModal(True)
        dialog.setWindowTitle(f"搜索引擎 Dork 骨架 · {screen.domain}")
        dialog.resize(760, 520)
        layout = QVBoxLayout(dialog)
        title = QLabel(f"搜索引擎 Dork 骨架 · {screen.domain}")
        title.setProperty("role", "dialogTitle")
        layout.addWidget(title)
        hint = QLabel("仅展示与复制，不会自动调用任何搜索引擎。使用前请确认目标在授权范围内。")
        hint.setWordWrap(True)
        hint.setProperty("role", "hint")
        layout.addWidget(hint)
        area = QPlainTextEdit("\n".join(screen.dorks))
        area.setReadOnly(True)
        layout.addWidget(area, 1)
        status = QLabel("")
        status.setProperty("role", "hint")
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        copy_btn = QPushButton("复制全部")
        copy_btn.setProperty("variant", "primary")
        close_btn = QPushButton("关闭")
        buttons.addWidget(copy_btn)
        buttons.addWidget(close_btn)
        layout.addLayout(buttons)
        layout.addWidget(status)

        def copy_all() -> None:
            self.copy_to_clipboard("\n".join(screen.dorks))
            status.setText("已复制全部 dork 骨架到剪贴板（未调用搜索引擎）")

        copy_btn.clicked.connect(copy_all)
        close_btn.clicked.connect(dialog.accept)
        dialog.show()

    def _ask_modal_sync(self, screen: Any) -> Any:
        holder: dict[str, Any] = {}
        done = threading.Event()

        def push() -> None:
            def callback(result: Any) -> None:
                holder["result"] = result
                done.set()

            try:
                self.push_screen(screen, callback=callback)
            except Exception:
                holder["result"] = None
                done.set()

        try:
            self.call_from_thread(push)
        except Exception:
            return None
        while not done.wait(0.1):
            if self._app_closing:
                return None
        return holder.get("result")

    # ----------------------------------------------------------------- tickers
    def _tick(self) -> None:
        if not self._initialized or self._app_closing:
            return
        try:
            self._update_top()
            self._update_bottom()
            if len(self.engine.logs) != self._last_log_count:
                self._refresh_logs()
                self._last_log_count = len(self.engine.logs)
        except Exception:
            return

    # --------------------------------------------------------------- top/status
    def _update_top(self) -> None:
        target = self.engine.target
        line = self.query_one("#top-line1")
        labels = self.query_one("#stage-labels")
        bar = self.query_one("#stage-progress")
        notes_count = sum(1 for f in self.engine.findings if f.category in NOTES_CATEGORIES)
        sens_count = sum(1 for f in self.engine.findings if f.category == "sensitive_pattern")
        err_count = sum(1 for f in self.engine.findings if f.category == "error_leak")
        used, limit = self.engine.budget.snapshot()
        rps = self.engine.limiter.recent_rps()
        mode_text = ""
        if self.engine.options.get("directory_tool") == "builtin":
            mode_text = " │ 目录发现降级模式"
        if target is None:
            head = "recon-tui │ 未选择目标 │ 范围: - │ 阶段: -"
        else:
            scope = ", ".join(target.in_scope) if target.in_scope else "-"
            if target.out_of_scope:
                scope += " !排除 " + ", ".join(target.out_of_scope)
            if len(scope) > 34:
                scope = scope[:31] + "…"
            current = STAGE_LABELS.get(self.engine.current_stage, "空闲")
            name = target.name or target.primary_domain or target.id
            domain = target.primary_domain or "-"
            target_label = name
            if domain != "-" and name != domain:
                target_label += f" ({domain})"
            head = f"recon-tui │ 目标: {target_label} │ 范围: {scope} │ 阶段: {current}"
        head += (
            f" │ 速率: {rps:.1f} req/s · 预算: {used}/{_budget_limit_text(limit)} │ "
            f"备注提取: {notes_count} / 敏感模式: {sens_count} / 错误页泄露: {err_count}{mode_text}"
        )
        line.update(head)

        done = 0
        parts: list[str] = []
        tool_name = self.engine.options.get("directory_tool", "dirsearch")
        for stage_key in STAGES:
            state = self.engine.stage_states.get(stage_key, {})
            status = state.get("status", "idle")
            if status == "done":
                done += 1
                icon = "✓"
            elif status == "running" or (self._stage_running and self._current_worker_stage == stage_key):
                icon = "▶"
            elif status in {"cancelled", "budget", "error"}:
                icon = "!"
            else:
                icon = "·"
            label = stage_key
            if stage_key == "directory":
                label = f"directory({tool_name})"
            parts.append(f"{icon} {label}")
        bar.progress = done
        labels.update(" → ".join(parts))

    def _update_bottom(self) -> None:
        bar = self.query_one("#status-bar")
        used, limit = self.engine.budget.snapshot()
        target = self.engine.target
        stage = STAGE_LABELS.get(self.engine.current_stage, "-") if target else "-"
        selected = self._finding_map.get(self._selected_id or "")
        selected_text = f"{selected.category}: {_one_line(selected.title, 40)}" if selected else "-"
        elapsed = _human_elapsed(time.monotonic() - self._stage_started) if self._stage_running and self._stage_started else "-"
        text = (
            f"阶段: {stage} │ 选中: {selected_text} │ "
            f"速率: {self.engine.limiter.recent_rps():.1f} req/s · {used}/{_budget_limit_text(limit)} │ "
            f"blocked: {len(self.engine.scope.blocked)} │ {'运行 ' + elapsed if self._stage_running else '空闲'} │ "
            f"最近: {_one_line(self._last_action, 80)}"
        )
        bar.update(text)

    # ----------------------------------------------------------------- target UI
    def _reset_target_form(self) -> None:
        self._suspend_events += 1
        try:
            self.query_one("#target-select").value = QtSelect.NULL  # type: ignore[attr-defined]
            self.query_one("#target-name").value = ""  # type: ignore[attr-defined]
            self.query_one("#target-domain").value = ""  # type: ignore[attr-defined]
            self.query_one("#target-urls").load_text("")  # type: ignore[attr-defined]
            self.query_one("#in-scope").load_text("")  # type: ignore[attr-defined]
            self.query_one("#out-of-scope").load_text("")  # type: ignore[attr-defined]
            self.query_one("#target-notes").load_text("")  # type: ignore[attr-defined]
            self._form_target_id = None
        except Exception:
            pass
        finally:
            self._suspend_events -= 1

    def _fill_target_form(self, target: Target | None) -> None:
        self._suspend_events += 1
        try:
            if target is None:
                self._reset_target_form()
                return
            try:
                select = self.query_one("#target-select")
                if target.id in self._targets:
                    select.value = target.id  # type: ignore[attr-defined]
            except Exception:
                pass
            self.query_one("#target-name").value = target.name  # type: ignore[attr-defined]
            self.query_one("#target-domain").value = target.primary_domain  # type: ignore[attr-defined]
            self.query_one("#target-urls").load_text("\n".join(target.urls))  # type: ignore[attr-defined]
            self.query_one("#in-scope").load_text("\n".join(target.in_scope))  # type: ignore[attr-defined]
            self.query_one("#out-of-scope").load_text("\n".join(target.out_of_scope))  # type: ignore[attr-defined]
            self.query_one("#target-notes").load_text(target.notes)  # type: ignore[attr-defined]
            self._form_target_id = target.id
        except Exception:
            pass
        finally:
            self._suspend_events -= 1

    def _load_rate_fields(self) -> None:
        cfg = self.engine.cfg
        self._suspend_events += 1
        try:
            self.query_one("#rate-max-rps").value = str(cfg.max_rps)  # type: ignore[attr-defined]
            self.query_one("#rate-per-host").value = str(cfg.per_host_rps)  # type: ignore[attr-defined]
            self.query_one("#rate-max-total").value = str(cfg.max_total_requests)  # type: ignore[attr-defined]
            self.query_one("#rate-max-concurrency").value = str(cfg.max_concurrency)  # type: ignore[attr-defined]
            self.query_one("#rate-timeout").value = str(cfg.request_timeout)  # type: ignore[attr-defined]
            self.query_one("#rate-max-depth").value = str(cfg.max_depth)  # type: ignore[attr-defined]
            self.query_one("#rate-user-agent").value = cfg.user_agent  # type: ignore[attr-defined]
        except Exception:
            pass
        finally:
            self._suspend_events -= 1

    def _apply_rate_fields(self) -> None:
        try:
            max_rps = int(self.query_one("#rate-max-rps").value)  # type: ignore[attr-defined]
            per_host = int(self.query_one("#rate-per-host").value)  # type: ignore[attr-defined]
            max_total = int(self.query_one("#rate-max-total").value)  # type: ignore[attr-defined]
            conc = int(self.query_one("#rate-max-concurrency").value)  # type: ignore[attr-defined]
            timeout = int(self.query_one("#rate-timeout").value)  # type: ignore[attr-defined]
            depth = int(self.query_one("#rate-max-depth").value)  # type: ignore[attr-defined]
            ua = self.query_one("#rate-user-agent").value.strip()  # type: ignore[attr-defined]
        except ValueError:
            self.notify("速率配置必须是整数", severity="error", timeout=5)
            return
        rate = RateConfig(
            max_rps=max_rps,
            per_host_rps=per_host,
            max_total_requests=max_total,
            max_concurrency=conc,
            request_timeout=timeout,
            max_depth=depth,
            user_agent=ua,
        ).validate()
        self.engine.set_rate_config(rate)
        self._budget_increment = max(1, rate.max_total_requests)
        self._load_rate_fields()
        self.engine.persist()
        self._last_action = f"速率配置已应用: max_rps={rate.max_rps}, per_host={rate.per_host_rps}, 预算={_budget_limit_text(rate.max_total_requests)}"
        self._refresh_all()
        self.notify("速率与预算配置已应用")

    def _refresh_target_select(self) -> None:
        select = self.query_one("#target-select")
        options = []
        for target in self._targets.values():
            label = f"{target.name or target.primary_domain} · {target.primary_domain or '-'}"
            options.append((label[:44], target.id))
        self._suspend_events += 1
        try:
            select.set_options(options)  # type: ignore[attr-defined]
            if self.engine.target is not None and self.engine.target.id in self._targets:
                select.value = self.engine.target.id  # type: ignore[attr-defined]
            else:
                select.value = QtSelect.NULL  # type: ignore[attr-defined]
        except Exception:
            pass
        finally:
            self._suspend_events -= 1

    @staticmethod
    def _lines_from(text: str) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for raw in (text or "").splitlines():
            value = raw.strip()
            if not value or value.startswith("#") or value in seen:
                continue
            seen.add(value)
            out.append(value)
        return out

    def _ensure_authorized(self, target: Target | None) -> None:
        """界面简化模式：所有添加/加载/恢复的目标都自动确认授权。"""
        if target is None:
            return
        changed = False
        if not target.authorized:
            target.authorized = True
            changed = True
        if not (target.authorization_note or "").strip():
            target.authorization_note = AUTO_AUTH_NOTE
            changed = True
        if changed and self.engine.target is not None and self.engine.target.id == target.id:
            self.engine.update_target(target)
            self._targets[target.id] = target

    def _parse_target_form(self, existing: Target | None) -> Target | None:
        name = self.query_one("#target-name").value.strip()  # type: ignore[attr-defined]
        raw_domain = self.query_one("#target-domain").value.strip().lower()  # type: ignore[attr-defined]
        if raw_domain:
            raw_domain = raw_domain.rstrip(".")
            if "://" in raw_domain:
                raw_domain = (urlsplit(raw_domain).hostname or "").lower()
        if not raw_domain:
            self.notify("请填写主域名", severity="error")
            return None
        if "/" in raw_domain or " " in raw_domain:
            self.notify("主域名格式无效（只填写域名，不要包含路径）", severity="error")
            return None
        urls = self._lines_from(self.query_one("#target-urls").text)  # type: ignore[attr-defined]
        in_scope = self._lines_from(self.query_one("#in-scope").text)  # type: ignore[attr-defined]
        out_scope = self._lines_from(self.query_one("#out-of-scope").text)  # type: ignore[attr-defined]
        if not in_scope:
            in_scope = [raw_domain]
            try:
                ipaddress.ip_address(raw_domain)
            except ValueError:
                in_scope.append(f"*.{raw_domain}")
        target = existing if existing is not None else Target()
        target.name = name or raw_domain
        target.primary_domain = raw_domain
        target.urls = urls
        target.in_scope = in_scope
        target.out_of_scope = out_scope
        target.notes = self.query_one("#target-notes").text  # type: ignore[attr-defined]
        target.authorized = True
        if not (target.authorization_note or "").strip():
            target.authorization_note = AUTO_AUTH_NOTE
        return target

    def _action_add_target(self) -> None:
        if self._stage_running:
            self.notify("阶段运行中，请先中止", severity="warning")
            return
        target = self._parse_target_form(None)
        if target is None:
            return
        self.engine.set_target(target)
        self._targets[target.id] = target
        self._form_target_id = target.id
        self.engine.persist()
        self._fill_target_form(target)
        self._refresh_target_select()
        self._selected_id = None
        self._selected_secret_id = None
        self._selected_sensitive_id = None
        self._full_display = None
        self._last_action = f"已添加目标: {target.name}"
        self._refresh_all()
        self.notify(f"目标已添加: {target.name}")

    def _action_save_target(self) -> None:
        if self._stage_running:
            self.notify("阶段运行中，请先中止", severity="warning")
            return
        current = self.engine.target
        if current is None or self._form_target_id != current.id:
            self.notify("当前表单不是已加载目标；新目标请点击“添加目标”", severity="warning")
            return
        updated = self._parse_target_form(current)
        if updated is None:
            return
        self.engine.update_target(updated)
        self._targets[updated.id] = updated
        self._fill_target_form(updated)
        self._refresh_target_select()
        self._last_action = f"已保存目标更新: {updated.name}"
        self._refresh_all()
        self.notify("当前目标已更新")

    def _action_new_target_form(self) -> None:
        self._reset_target_form()
        self._last_action = "已清空表单；可填写新目标并点击添加目标"
        self._update_bottom()
        self.notify("已清空表单（当前已加载目标不会被删除）")

    def _action_quick_start(self) -> None:
        """输入 URL 后直接创建目标并运行内置 Web 侦察，不弹授权/阶段确认框。"""
        if self._stage_running:
            self.notify("当前已有阶段在运行，请先中止", severity="warning")
            return
        raw = self.query_one("#quick-url").value.strip()  # type: ignore[attr-defined]
        if not raw:
            self.notify("请先输入目标 URL", severity="warning")
            self.query_one("#quick-url").setFocus()  # type: ignore[attr-defined]
            return
        candidate = raw if "://" in raw else ("https:" + raw if raw.startswith("//") else "https://" + raw)
        try:
            parts = urlsplit(candidate)
            host = (parts.hostname or "").strip().lower().rstrip(".")
            port = parts.port  # 触发非法端口校验
            scheme = parts.scheme.lower()
        except ValueError as exc:
            self.notify(f"URL 格式无效: {exc}", severity="error")
            return
        if scheme not in {"http", "https"} or not host or any(ch.isspace() for ch in host):
            self.notify("请输入 http:// 或 https:// URL", severity="error")
            return
        if parts.username or parts.password:
            self.notify("URL 中不支持用户名/密码，请先移除凭据", severity="error")
            return
        url = urlunsplit((scheme, parts.netloc, parts.path or "/", parts.query, ""))
        in_scope = [host]
        try:
            ipaddress.ip_address(host)
        except ValueError:
            in_scope.append(f"*.{host}")
        target = Target(
            name=host,
            primary_domain=host,
            urls=[url],
            in_scope=in_scope,
            out_of_scope=[],
            notes="快速开始（由 URL 自动创建）",
            authorized=True,
            authorization_note=QUICK_AUTH_NOTE,
        )
        self.engine.set_target(target)
        self.engine.options["sensitive_file_probe"] = False
        self._suspend_events += 1
        try:
            self.query_one("#chk-sensitive-probe").value = False  # type: ignore[attr-defined]
        except Exception:
            pass
        finally:
            self._suspend_events -= 1
        self._targets[target.id] = target
        self._form_target_id = target.id
        self._selected_id = None
        self._selected_secret_id = None
        self._selected_sensitive_id = None
        self._full_display = None
        self.engine.persist()
        self._fill_target_form(target)
        self._refresh_target_select()
        self._refresh_all()
        self.notify(
            f"快速开始: {host} · active → fingerprint → js_analysis → notes",
            timeout=5,
        )
        self._last_action = "快速开始：仅内置 Web 侦察；不弹阶段确认，可 Esc 中止"
        self._quick_sequence = True
        self._sequence = list(QUICK_WEB_STAGES[1:])
        self._start_stage_worker(QUICK_WEB_STAGES[0])

    def _action_resume(self) -> None:
        if self._stage_running:
            self.notify("阶段运行中，请先中止", severity="warning")
            return
        data = self.engine.store.load_latest()
        if not data:
            self.notify("没有可恢复的会话", severity="warning")
            return
        if not self.engine.load_session(data):
            self.notify("会话文件无法加载", severity="error")
            return
        target = self.engine.target
        if target is not None:
            self._ensure_authorized(target)
            self._targets[target.id] = target
            self._fill_target_form(target)
        self._selected_id = None
        self._full_display = None
        self._refresh_target_select()
        self._refresh_all()
        self._last_action = "已恢复最近会话"
        self.notify("已恢复最近会话（完整敏感值不会从磁盘恢复）")

    # ------------------------------------------------------------- event bridge
    @staticmethod
    def _display_command(cmd: list[str]) -> str:
        return shlex.join([str(x) for x in cmd])

    def _worker_progress(self, message: str, current: int | None, total: int | None) -> None:
        try:
            self.call_from_thread(self._on_progress, message, current, total)
        except Exception:
            pass

    def _on_progress(self, message: str, current: int | None, total: int | None) -> None:
        if self._app_closing:
            return
        suffix = f" [{current}/{total}]" if current is not None and total is not None else ""
        self._last_action = f"{message}{suffix}"
        self._update_bottom()

    def _worker_confirm_tool(self, cmd: list[str], adapter: Any, description: str) -> bool:
        display = self._display_command(cmd)
        extra = ""
        if adapter.id == "dirsearch":
            extra = (
                "\n预算已按字典行数预扣；--max-rate 与并发参数来自 RateConfig。"
                "命令参数列表执行（shell=False）。"
            )
        body = (
            f"外部工具: {adapter.name}\n阶段: {STAGE_LABELS.get(adapter.stage, adapter.stage)}\n说明: {description}\n"
            f"{extra}\n\n将要执行的命令（参数列表，shell=False）：\n{display}\n\n"
            "确认后才会执行；取消不会静默降级。"
        )
        screen = ConfirmScreen(
            f"确认执行外部工具：{adapter.name}",
            body,
            confirm_label="确认执行",
            cancel_label="取消",
        )
        return bool(self._ask_modal_sync(screen))

    def _worker_confirm_sensitive(self, preview: list[dict[str, Any]]) -> bool:
        lines = []
        for item in preview:
            lines.append(f"- [{item.get('severity', 'medium')}] {item.get('url')}")
        body = (
            f"将探测以下 {len(preview)} 个敏感路径的存在性：\n\n"
            + "\n".join(lines)
            + "\n\n约束：仅发送 HEAD（不可用时 GET 且不读取响应体）；不下载/不解析文件内容；"
            "仅记录 200 存在性；每次请求经过 ScopeChecker、RateLimiter 与预算。\n\n"
            "确认继续吗？"
        )
        screen = ConfirmScreen(
            "敏感文件探测（仅存在性，需确认）",
            body,
            confirm_label="确认探测",
            cancel_label="取消",
        )
        return bool(self._ask_modal_sync(screen))

    def _worker_run_stage(self, stage: str) -> None:
        err: tuple[str, Any] | None = None
        try:
            self.engine.run_stage(
                stage,
                progress_cb=self._worker_progress,
                tool_confirm=self._worker_confirm_tool,
                sensitive_confirm=self._worker_confirm_sensitive,
            )
        except BudgetPreflightError as exc:
            err = ("budget_preflight", exc)
        except BudgetExceeded as exc:
            err = ("budget", exc)
        except StageCancelled as exc:
            err = ("cancelled", exc)
        except ToolUnavailable as exc:
            err = ("tool_unavailable", exc)
        except ScopeViolation as exc:
            err = ("scope", exc)
        except AuthorizationError as exc:
            err = ("auth", exc)
        except Exception as exc:  # noqa: BLE001
            err = ("error", exc)
        try:
            self.call_from_thread(self._stage_finished, stage, err)
        except Exception:
            pass

    def _start_stage_worker(self, stage: str, *, resuming: bool = False) -> None:
        if not resuming:
            self._budget_increment = max(1, self.engine.cfg.max_total_requests)
        self._stage_running = True
        self._current_worker_stage = stage
        self._stage_started = time.monotonic()
        self._last_action = f"正在执行: {STAGE_LABELS.get(stage, stage)}"
        self._update_stage_controls()
        self._update_top()
        self._update_bottom()
        self.run_worker(lambda: self._worker_run_stage(stage), thread=True, exclusive=True, group="stage")

    def _stage_finished(self, stage: str, err: tuple[str, Any] | None) -> None:
        self._stage_running = False
        self._current_worker_stage = None
        self._stage_started = 0.0
        if err is not None:
            kind, value = err
            if kind == "budget":
                self._last_action = "已达请求预算上限，等待用户决定"
                self._refresh_all()
                self._handle_budget_pause(stage, value)
                return
            self._sequence = []
            self._quick_sequence = False
            if kind == "tool_unavailable":
                self._refresh_all()
                self._handle_tool_unavailable(stage, value)
                return
            if kind == "budget_preflight":
                message = str(value)
                self._last_action = "预计请求数超出预算上限，目录发现未执行"
                self.notify(message, severity="error", timeout=8)
            elif kind == "cancelled":
                self._sequence = []
                self._last_action = "已中止当前阶段；已完成发现保留"
                self.engine.log("info", f"用户中止阶段: {STAGE_LABELS.get(stage, stage)}")
            elif kind == "scope":
                self._sequence = []
                self._last_action = f"范围校验拒绝执行: {getattr(value, 'reason', str(value))}"
                self.notify(self._last_action, severity="error", timeout=8)
            elif kind == "auth":
                self._last_action = f"目标尚未确认授权: {value}"
                self.notify(self._last_action, severity="error", timeout=7)
            else:
                self._sequence = []
                self._last_action = f"阶段失败: {type(value).__name__}: {value}"
                self.notify(self._last_action, severity="error", timeout=8)
        else:
            self._last_action = f"阶段完成: {STAGE_LABELS.get(stage, stage)}"
            if self._sequence:
                self.set_timer(0.05, self._continue_sequence)
            else:
                self._quick_sequence = False
        self._refresh_all()

    def _continue_sequence(self) -> None:
        if self._stage_running or not self._sequence or self._app_closing:
            return
        stage = self._sequence.pop(0)
        if self._quick_sequence:
            self._start_stage_worker(stage)
        else:
            self._request_run_stage(stage, from_sequence=True)

    def _handle_budget_pause(self, stage: str, exc: BudgetExceeded) -> None:
        used, limit = self.engine.budget.snapshot()
        body = (
            f"阶段: {STAGE_LABELS.get(stage, stage)}\n"
            f"预算: {used}/{limit}（本次需要 {exc.requested}）\n\n"
            f"继续将追加预算并恢复当前阶段（已完成项将跳过）；拒绝则中止当前阶段，已完成发现保留。"
        )

        def callback(ok: bool | None) -> None:
            if ok:
                additional = max(1, self._budget_increment)
                new_limit = self.engine.increase_budget(additional)
                self._last_action = f"预算已追加至 {new_limit}，恢复阶段: {STAGE_LABELS.get(stage, stage)}"
                self.engine.log("info", f"用户确认追加预算 {additional}，新预算上限 {new_limit}，恢复阶段 {stage}")
                self._refresh_all()
                self._start_stage_worker(stage, resuming=True)
            else:
                self._sequence = []
                self._quick_sequence = False
                self._last_action = "已中止当前阶段（达预算上限）；已完成发现保留"
                state = self.engine.stage_states.get(stage)
                if state is not None:
                    state["status"] = "cancelled"
                self.engine.log("warning", "用户在预算上限提示处拒绝继续，阶段已中止")
                self.engine.persist()
                self._refresh_all()

        self.push_screen(
            ConfirmScreen(
                "已达请求预算上限，是否继续？",
                body,
                confirm_label="继续（追加预算）",
                cancel_label="中止当前阶段",
                confirm_variant="warning",
            ),
            callback=callback,
        )

    def _handle_tool_unavailable(self, stage: str, exc: ToolUnavailable) -> None:
        self._sequence = []
        if stage == "directory" and exc.adapter_id == "dirsearch":
            body = (
                f"{exc}\n\n{exc.hint}\n\n"
                "不会静默降级。请选择：\n"
                "- 保持 dirsearch：安装/修复后重新运行；\n"
                "- 切换到内置降级：使用内置字典 + robots.txt + JS 线索，仍然需要重新确认阶段，"
                "并继续受范围、速率与预算约束。"
            )

            def callback(ok: bool | None) -> None:
                if ok:
                    self.engine.options["directory_tool"] = "builtin"
                    self._suspend_events += 1
                    try:
                        self.query_one("#dir-tool-select").value = "builtin"  # type: ignore[attr-defined]
                    except Exception:
                        pass
                    finally:
                        self._suspend_events -= 1
                    self.engine.log("warning", "用户确认切换到内置降级模式")
                    self._last_action = "已切换到目录发现降级模式（需重新确认阶段）"
                    self._refresh_all()
                    self._request_run_stage("directory")
                else:
                    self._last_action = "保持 dirsearch（未降级，目录发现未执行）"
                    self._refresh_all()

            self.push_screen(
                ConfirmScreen(
                    "dirsearch 不可用",
                    body,
                    confirm_label="切换到内置降级",
                    cancel_label="保持 dirsearch",
                    confirm_variant="warning",
                ),
                callback=callback,
            )
        else:
            self._last_action = f"外部工具不可用: {exc}"
            self.engine.log("warning", self._last_action)
            self.notify(self._last_action, severity="error", timeout=8)
            self._refresh_all()

    # ------------------------------------------------------------ stage request
    def _request_run_stage(self, stage: str, *, from_sequence: bool = False, extra_note: str = "") -> None:
        target = self.engine.target
        if target is None:
            self.notify("请先添加/选择目标", severity="warning")
            self._sequence = []
            return
        if self._stage_running:
            self.notify("当前已有阶段在运行", severity="warning")
            return
        if not from_sequence:
            self._sequence = []
            self._quick_sequence = False
        if stage_requires_authorization(stage) and not target_is_authorized(target):
            self.notify("目标尚未确认授权，无法执行主动阶段", severity="error", timeout=6)
            if from_sequence:
                self._sequence = []
            return
        if stage == "notes" and self.engine.options.get("sensitive_file_probe") and not target_is_authorized(target):
            self.notify("目标尚未确认授权，敏感文件探测不可执行", severity="error")
            if from_sequence:
                self._sequence = []
            return
        est = self.engine.estimate_requests(stage)
        used, limit = self.engine.budget.snapshot()
        remaining = max(0, limit - used) if limit > 0 else None
        if remaining is not None:
            budget_line = f"当前预算: 已用 {used}/{limit}，剩余 {remaining}\n"
        else:
            budget_line = f"当前预算: 已用 {used}/无限制\n"
        body = (
            f"阶段: {STAGE_LABELS.get(stage, stage)}\n"
            f"目标: {target.name or target.primary_domain} ({target.primary_domain})\n"
            f"范围: {target.scope_summary()}\n\n"
            f"预计请求数: {est.get('requests', 0)}（{est.get('detail', '')}）\n"
            f"{budget_line}"
        )
        if remaining is not None and est.get("requests", 0) > remaining:
            body += "\n注意：预计请求数超过当前剩余预算，执行中可能在预算上限暂停并询问是否继续。\n"
        if stage == "notes" and self.engine.options.get("sensitive_file_probe"):
            body += "\n敏感文件探测已勾选：阶段内会先显示路径列表并再次要求确认；未确认不发出探测请求。\n"
        if extra_note:
            body += "\n" + extra_note + "\n"
        body += "\n所有请求受范围、速率与预算约束；仅使用 GET/HEAD。"

        def callback(ok: bool | None) -> None:
            if ok:
                self._start_stage_worker(stage)
            else:
                if from_sequence:
                    self._sequence = []
                self._quick_sequence = False
                self._last_action = f"用户取消阶段: {STAGE_LABELS.get(stage, stage)}"
                self._refresh_all()

        self.push_screen(
            ConfirmScreen(
                f"确认执行阶段：{STAGE_LABELS.get(stage, stage)}",
                body,
                confirm_label="确认执行",
                cancel_label="取消",
            ),
            callback=callback,
        )

    def _stage_checkbox_enabled(self, stage: str) -> bool:
        try:
            return bool(self.query_one(f"#stage-{stage}").value)  # type: ignore[attr-defined]
        except Exception:
            return stage != "port_scan"

    def _run_all_enabled(self) -> None:
        if self.engine.target is None:
            self.notify("请先添加/选择目标", severity="warning")
            return
        if self._stage_running:
            self.notify("当前已有阶段在运行", severity="warning")
            return
        auth = target_is_authorized(self.engine.target)
        queue: list[str] = []
        skipped: list[str] = []
        for stage in STAGES:
            if not self._stage_checkbox_enabled(stage):
                continue
            if stage in ACTIVE_STAGES and not auth:
                skipped.append(stage)
                continue
            queue.append(stage)
        if not queue:
            self.notify("没有可执行的已启用阶段（主动阶段需要授权）", severity="warning")
            return
        if skipped:
            self.notify(f"未授权，已跳过主动阶段: {', '.join(skipped)}", severity="warning", timeout=5)
        self._quick_sequence = False
        self._sequence = queue[1:]
        self._request_run_stage(queue[0], from_sequence=True)

    def _abort_stage(self) -> None:
        if not self._stage_running:
            self._last_action = "当前没有运行中的阶段"
            self._update_bottom()
            return
        self._sequence = []
        self._quick_sequence = False
        self.engine.abort()
        self._last_action = "正在中止当前阶段…（等待在途请求结束）"
        self.engine.log("warning", "用户请求中止当前阶段")
        try:
            self.query_one("#btn-abort").disabled = True  # type: ignore[attr-defined]
        except Exception:
            pass
        self._update_bottom()

    def _update_stage_controls(self) -> None:
        target = self.engine.target
        auth = bool(target is not None and target_is_authorized(target))
        running = self._stage_running
        for stage in STAGES:
            try:
                button = self.query_one(f"#btn-run-{stage}")
                button.disabled = target is None or running or (stage in ACTIVE_STAGES and not auth)  # type: ignore[attr-defined]
                button.tooltip = "需要授权确认" if (stage in ACTIVE_STAGES and not auth) else None  # type: ignore[attr-defined]
            except Exception:
                pass
            try:
                self.query_one(f"#stage-{stage}").disabled = running  # type: ignore[attr-defined]
            except Exception:
                pass
        try:
            self.query_one("#btn-run-all").disabled = target is None or running  # type: ignore[attr-defined]
            self.query_one("#btn-abort").disabled = not running  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            sensitive = self.query_one("#chk-sensitive-probe")
            sensitive.disabled = running or not auth  # type: ignore[attr-defined]
            if not auth and sensitive.value:  # type: ignore[attr-defined]
                self._suspend_events += 1
                try:
                    sensitive.value = False  # type: ignore[attr-defined]
                finally:
                    self._suspend_events -= 1
                self.engine.options["sensitive_file_probe"] = False
            self.query_one("#btn-sensitive-only").disabled = running or not auth  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            self.query_one("#chk-enhance-mode").disabled = running  # type: ignore[attr-defined]
        except Exception:
            pass
        dir_ok = bool(self.engine.adapters.get("dirsearch") and self.engine.adapters.get("dirsearch").available())
        try:
            self.query_one("#btn-switch-fallback").disabled = dir_ok or running  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            self.query_one("#dir-tool-select").disabled = running  # type: ignore[attr-defined]
        except Exception:
            pass
        for adapter in self.engine.adapters.all():
            if adapter.id in {"dirsearch", "ffuf"}:
                continue
            try:
                cb = self.query_one(f"#chk-adapter-{adapter.id}")
                cb.disabled = running or not adapter.available() or (  # type: ignore[attr-defined]
                    adapter.stage in ACTIVE_STAGES and not auth
                )
            except Exception:
                pass

    # ---------------------------------------------------------------- refresh
    def _refresh_all(self) -> None:
        self._finding_map = {f.id: f for f in self.engine.findings}
        if self._selected_id and self._selected_id not in self._finding_map:
            self._selected_id = None
            self._full_display = None
        if self._selected_secret_id and self._selected_secret_id not in self._finding_map:
            self._selected_secret_id = None
        if self._selected_sensitive_id and self._selected_sensitive_id not in self._finding_map:
            self._selected_sensitive_id = None
        self._refresh_overview()
        self._refresh_domains()
        self._refresh_services()
        self._refresh_paths()
        self._refresh_tech()
        self._refresh_errors()
        self._refresh_blocked()
        self._refresh_raw()
        self._refresh_logs()
        self._refresh_report()
        self._refresh_detail()
        self._update_full_buttons()
        self._update_stage_controls()
        self._update_top()
        self._update_bottom()

    def _refresh_overview(self) -> None:
        table = self.query_one("#overview-table")
        cat = self.query_one("#filter-category").value  # type: ignore[attr-defined]
        src = self.query_one("#filter-source").value  # type: ignore[attr-defined]
        conf = self.query_one("#filter-confidence").value  # type: ignore[attr-defined]
        sev = self.query_one("#filter-severity").value  # type: ignore[attr-defined]
        query = self.query_one("#filter-search").value.strip().lower()  # type: ignore[attr-defined]
        findings = list(self.engine.findings)
        filtered = []
        for f in findings:
            if cat not in ("all", QtSelect.NULL) and f.category != cat:
                continue
            if src not in ("all", QtSelect.NULL) and f.source_module != src:
                continue
            if conf not in ("all", QtSelect.NULL) and f.confidence != conf:
                continue
            if sev not in ("all", QtSelect.NULL) and f.severity != sev:
                continue
            if query:
                hay = " ".join(
                    [f.title, f.detail, f.evidence, f.source_module, f.category, " ".join(f.tags)]
                ).lower()
                if query not in hay:
                    continue
            filtered.append(f)
        filtered.sort(
            key=lambda f: (
                CATEGORY_ORDER.get(f.category, 999),
                -SEVERITY_RANK.get(f.severity, 0),
                -CONF_RANK.get(f.confidence, 0),
                f.title,
            )
        )
        self._suspend_events += 1
        try:
            table.clear(columns=False)  # type: ignore[attr-defined]
            cursor_idx = None
            for idx, f in enumerate(filtered):
                if f.id == self._selected_id:
                    cursor_idx = idx
                table.add_row(  # type: ignore[attr-defined]
                    f.category,
                    _one_line(f.title, 90),
                    f.source_module,
                    f.confidence,
                    f.severity,
                    _one_line(f.summary, 110),
                    key=f.id,
                )
            if cursor_idx is not None:
                table.move_cursor(row=cursor_idx)  # type: ignore[attr-defined]
            summary = self.query_one("#overview-summary")
            summary.update(f"显示 {len(filtered)} / {len(findings)} 条发现 · 按 category 排序（共 {len(self.engine.findings)} 条）")
        finally:
            self._suspend_events -= 1
        self._update_overview_selected()

    def _update_overview_selected(self) -> None:
        static = self.query_one("#overview-selected")
        finding = self._finding_map.get(self._selected_id or "")
        if not finding:
            static.update("选择一条 Finding 查看 detail / evidence / reproduce_cmd")
            return
        text = _Text()
        text.append(f"{finding.title}\n")
        text.append(f"{finding.category} · {finding.confidence} · {finding.severity} · {finding.source_module}\n")
        text.append(_one_line(finding.detail, 600))
        if finding.evidence:
            text.append("\n证据: ")
            text.append(_one_line(finding.evidence, 500))
        if finding.reproduce_cmd:
            text.append("\n复现: ")
            text.append(_one_line(finding.reproduce_cmd, 400))
        static.update(text)

    def _select_common(self, finding: Finding, *, table_id: str) -> None:
        if self._full_display and self._full_display.get("finding_id") != finding.id:
            self._full_display = None
        self._selected_id = finding.id
        if table_id == "secret-table":
            self._selected_secret_id = finding.id
        elif table_id == "sensitive-table":
            self._selected_sensitive_id = finding.id
        self._update_overview_selected()
        self._refresh_detail()
        self._update_full_buttons()
        self._refresh_notes_view()
        self._refresh_sensitive_views()
        self._update_bottom()

    def _refresh_domains(self) -> None:
        dt = self.query_one("#domains-table")
        dns = self.query_one("#dns-table")
        domains = [f for f in self.engine.findings if f.category == "domain"]
        domains.sort(key=lambda f: (f.title, f.source_module))
        self._suspend_events += 1
        try:
            dt.clear(columns=False)  # type: ignore[attr-defined]
            for f in domains:
                src = _source_label(f.source_module)
                if "takeover" in f.tags:
                    src = "接管线索"
                dt.add_row(_one_line(f.title, 60), src, f.confidence, _one_line(f.evidence, 80), key=f.id)  # type: ignore[attr-defined]
            dns.clear(columns=False)  # type: ignore[attr-defined]
            records = [f for f in self.engine.findings if f.category == "dns_record"]
            records.sort(key=lambda f: f.title)
            for f in records:
                rr = _tag_value(f, "rrtype=", "PTR" if "ptr" in f.tags else "泛解析" if "wildcard" in f.tags else "-")
                host = f.title.replace(f"{rr} ", "", 1) if f.title.startswith(f"{rr} ") else f.title
                dns.add_row(rr, _one_line(host, 40), _one_line(f.detail, 100), _source_label(f.source_module), key=f.id)  # type: ignore[attr-defined]
            summary = self.query_one("#domains-summary")
            counts = Counter(_source_label(f.source_module) for f in domains)
            wildcard = any("wildcard" in f.tags for f in self.engine.findings)
            takeover = sum(1 for f in self.engine.findings if "takeover" in f.tags)
            parts = [f"子域/主机 {len(domains)} 条", f"来源: {', '.join(f'{k}={v}' for k, v in counts.items()) or '-'}"]
            if wildcard:
                parts.append("泛解析: 已发现（字典枚举置信度已降为 low）")
            if takeover:
                parts.append(f"接管线索: {takeover} 条（低置信度，不自动访问）")
            summary.update(" · ".join(parts))
        finally:
            self._suspend_events -= 1

    @staticmethod
    def _parse_kv_detail(detail: str, label: str) -> str:
        m = re.search(re.escape(label) + r":\s*([^；\n]+)", detail or "")
        return m.group(1).strip() if m else "-"

    def _refresh_services(self) -> None:
        table = self.query_one("#services-table")
        tls_table = self.query_one("#tls-table")
        services = [f for f in self.engine.findings if f.category == "http_service"]
        services.sort(key=lambda f: f.title)
        self._suspend_events += 1
        try:
            table.clear(columns=False)  # type: ignore[attr-defined]
            for f in services:
                url = _tag_value(f, "final_url=", f.title)
                status = _tag_value(f, "status=", "-")
                title = self._parse_kv_detail(f.detail, "标题")
                server = self._parse_kv_detail(f.detail, "Server")
                powered = self._parse_kv_detail(f.detail, "X-Powered-By")
                table.add_row(  # type: ignore[attr-defined]
                    _one_line(url, 50),
                    status,
                    _one_line(title, 30),
                    _one_line(server, 24),
                    _one_line(powered, 24),
                    f.confidence,
                    key=f.id,
                )
            tls_table.clear(columns=False)  # type: ignore[attr-defined]
            certs = [f for f in self.engine.findings if f.category == "tls_cert"]
            certs.sort(key=lambda f: f.title)
            for f in certs:
                host = f.title.replace("TLS 证书: ", "")
                subject = self._parse_kv_detail(f.detail, "Subject")
                issuer = self._parse_kv_detail(f.detail, "Issuer")
                days = _tag_value(f, "days_left=", "-")
                tls_table.add_row(host, _one_line(subject, 34), _one_line(issuer, 34), days, f.severity, key=f.id)  # type: ignore[attr-defined]
            chains = []
            for f in services:
                m = re.search(r"重定向链:\s*([^；\n]+)", f.detail or "")
                if m:
                    chains.append(f"{_tag_value(f, 'final_url=', f.title)}: {m.group(1)}")
            chain_static = self.query_one("#redirect-chain")
            chain_static.update("\n".join(chains) if chains else "（无重定向链）")
        finally:
            self._suspend_events -= 1

    def _refresh_paths(self) -> None:
        table = self.query_one("#paths-table")
        cats = {"path", "js_endpoint", "url", "robots", "sitemap"}
        rows = [f for f in self.engine.findings if f.category in cats]
        rows.sort(key=lambda f: (CATEGORY_ORDER.get(f.category, 999), f.title))
        self._suspend_events += 1
        try:
            table.clear(columns=False)  # type: ignore[attr-defined]
            for f in rows:
                source = _source_label(f.source_module)
                if f.source_module == "builtin_dir_enum":
                    source = "内置降级"
                elif f.category == "url" and f.source_module == "wayback":
                    source = "Wayback"
                status = _tag_value(f, "status=", "-")
                length = _tag_value(f, "length=", "-")
                kind = _tag_value(f, "kind=", f.category)
                table.add_row(  # type: ignore[attr-defined]
                    _one_line(f.title, 100),
                    status,
                    length,
                    source,
                    f.confidence,
                    kind,
                    key=f.id,
                )
            summary = self.query_one("#paths-summary")
            mode = self.engine.options.get("directory_tool", "dirsearch")
            mode_text = "目录发现降级模式" if mode == "builtin" else f"目录发现工具: {mode}"
            counts = Counter(f.category for f in rows)
            summary.update(f"{mode_text} · " + " · ".join(f"{k}={v}" for k, v in counts.items()))
        finally:
            self._suspend_events -= 1

    def _refresh_tech(self) -> None:
        tech_table = self.query_one("#tech-table")
        secret_table = self.query_one("#secret-table")
        notes_table = self.query_one("#notes-table")
        sensitive_table = self.query_one("#sensitive-table")
        self._suspend_events += 1
        try:
            tech_table.clear(columns=False)  # type: ignore[attr-defined]
            techs = [f for f in self.engine.findings if f.category in {"technology", "waf"}]
            techs.sort(key=lambda f: (0 if f.category == "waf" else 1, f.title))
            for f in techs:
                tech_table.add_row(  # type: ignore[attr-defined]
                    "WAF" if f.category == "waf" else "技术栈",
                    _one_line(f.title, 60),
                    f.confidence,
                    f.severity,
                    _one_line(f.evidence or f.detail, 90),
                    key=f.id,
                )
            secret_table.clear(columns=False)  # type: ignore[attr-defined]
            secrets = [f for f in self.engine.findings if f.category == "js_secret"]
            secret_table_cursor = None
            for idx, f in enumerate(secrets):
                if f.id == self._selected_secret_id:
                    secret_table_cursor = idx
                m = re.search(r"^JS 密钥:\s*(.*?)\s*\(", f.title)
                pattern_name = m.group(1) if m else f.title.replace("JS 密钥: ", "")
                redacted = self._parse_kv_detail(f.detail, "脱敏值")
                m2 = re.search(r"来源:\s*(\S+)", f.detail or "")
                source = m2.group(1) if m2 else _source_label(f.source_module)
                secret_table.add_row(pattern_name, redacted, _one_line(source, 50), f.confidence, f.severity, key=f.id)  # type: ignore[attr-defined]
            if secret_table_cursor is not None:
                secret_table.move_cursor(row=secret_table_cursor)  # type: ignore[attr-defined]
            notes_table.clear(columns=False)  # type: ignore[attr-defined]
            notes = [f for f in self.engine.findings if f.category in NOTES_CATEGORIES]
            notes.sort(key=lambda f: (CATEGORY_ORDER.get(f.category, 999), -f.occurrences, f.title))
            notes_cursor = None
            for idx, f in enumerate(notes):
                if f.id == self._selected_id:
                    notes_cursor = idx
                base_detail = f.detail.split("\n\n[聚合]", 1)[0]
                notes_table.add_row(  # type: ignore[attr-defined]
                    f.category,
                    _source_label(f.source_module),
                    _one_line(base_detail, 90),
                    f.confidence,
                    str(f.occurrences),
                    key=f.id,
                )
            if notes_cursor is not None:
                notes_table.move_cursor(row=notes_cursor)  # type: ignore[attr-defined]
            sensitive_table.clear(columns=False)  # type: ignore[attr-defined]
            sens = [f for f in self.engine.findings if f.category == "sensitive_pattern"]
            sens.sort(key=lambda f: (f.title, f.title))
            sens_cursor = None
            for idx, f in enumerate(sens):
                if f.id == self._selected_sensitive_id:
                    sens_cursor = idx
                pname = f.title.replace("敏感模式: ", "")
                redacted = self._parse_kv_detail(f.detail, "脱敏值") if "脱敏值" in f.detail else "（私钥块已省略）"
                source = _source_label(f.source_module)
                if f.locations:
                    source = _one_line(f.locations[0], 60)
                sensitive_table.add_row(pname, redacted, source, f.confidence, str(f.occurrences), key=f.id)  # type: ignore[attr-defined]
            if sens_cursor is not None:
                sensitive_table.move_cursor(row=sens_cursor)  # type: ignore[attr-defined]
        finally:
            self._suspend_events -= 1
        self._refresh_notes_view()
        self._refresh_sensitive_views()
        self._update_full_buttons()
        if self._selected_id and self._selected_id in self._finding_map:
            try:
                tech_i = next((i for i, f in enumerate(techs) if f.id == self._selected_id), None)
                if tech_i is not None:
                    tech_table.move_cursor(row=tech_i)  # type: ignore[attr-defined]
            except Exception:
                pass

    def _refresh_notes_view(self) -> None:
        static = self.query_one("#notes-view")
        f = self._finding_map.get(self._selected_id or "")
        if not f or f.category not in NOTES_CATEGORIES:
            static.update("选择一条备注查看完整内容与出现位置")
            return
        text = _Text()
        text.append(f"{f.title}\n")
        text.append(f"{f.category} · {f.source_module} · {f.confidence} · 出现 {f.occurrences} 次\n\n")
        text.append(f.detail)
        if f.locations:
            text.append("\n\n位置:\n")
            for loc in f.locations[:30]:
                text.append(f"  - {loc}\n")
        if f.reproduce_cmd:
            text.append("\n复现: ")
            text.append(str(f.reproduce_cmd))
        static.update(text)

    def _refresh_sensitive_views(self) -> None:
        full_display = self._full_display
        sens_static = self.query_one("#sensitive-full-display")
        secret_static = self.query_one("#secret-status")
        if (
            full_display
            and full_display.get("placement") == "sensitive"
            and full_display.get("finding_id") == self._selected_sensitive_id
        ):
            t = _Text()
            t.append("完整值（仅本地查看，勿外传）\n")
            t.append(str(full_display.get("value", "")))
            sens_static.update(t)
        else:
            sens_static.update("")
        if (
            full_display
            and full_display.get("placement") == "secret"
            and full_display.get("finding_id") == self._selected_secret_id
        ):
            t = _Text()
            t.append("完整值（仅本地查看，勿外传）: ")
            t.append(str(full_display.get("value", "")))
            secret_static.update(t)
        else:
            secret_static.update("选择密钥行后可查看完整值；完整值不会写入报告/会话。")

    def _refresh_errors(self) -> None:
        table = self.query_one("#errors-table")
        errors = [f for f in self.engine.findings if f.category == "error_leak"]
        errors.sort(key=lambda f: (f.title, f.locations[0] if f.locations else ""))
        self._suspend_events += 1
        try:
            table.clear(columns=False)  # type: ignore[attr-defined]
            for f in errors:
                err_type = _tag_value(f, "label=", f.title.replace("错误页泄露: ", ""))
                src = _one_line(f.locations[0] if f.locations else f.evidence, 48)
                table.add_row(  # type: ignore[attr-defined]
                    err_type,
                    f.severity,
                    src,
                    f.confidence,
                    _one_line(f.evidence, 100),
                    str(f.occurrences),
                    key=f.id,
                )
            summary = self.query_one("#errors-summary")
            summary.update(f"错误页泄露 Finding {len(errors)} 条（按错误类型聚合；仅匹配片段）")
        finally:
            self._suspend_events -= 1

    def _refresh_blocked(self) -> None:
        table = self.query_one("#blocked-table")
        blocked = list(self.engine.scope.blocked)
        self._suspend_events += 1
        try:
            table.clear(columns=False)  # type: ignore[attr-defined]
            for b in reversed(blocked[-300:]):
                table.add_row(_one_line(b.url, 70), _one_line(b.reason, 50), b.stage or "-", b.timestamp[11:19] if b.timestamp else "-")  # type: ignore[attr-defined]
            summary = self.query_one("#blocked-summary")
            shown = "（显示最近 300 条）" if len(blocked) > 300 else ""
            summary.update(f"blocked_requests: {len(blocked)} {shown}")
        finally:
            self._suspend_events -= 1

    def _refresh_raw(self) -> None:
        select = self.query_one("#raw-select")
        area = self.query_one("#raw-text")
        outputs = self.engine.raw_outputs
        self._suspend_events += 1
        try:
            if not outputs:
                select.set_options([])  # type: ignore[attr-defined]
                select.value = QtSelect.NULL  # type: ignore[attr-defined]
                self._raw_selected_value = None
                area.load_text("")  # type: ignore[attr-defined]
                self.query_one("#raw-status").update("暂无原始输出。执行主动阶段或外部工具后会显示。")
                return
            options = []
            for idx, item in enumerate(outputs):
                label = f"[{item.get('stage', '-')}] {item.get('label', '-')} ({idx + 1})"
                options.append((label[:76], str(idx)))
            select.set_options(options)  # type: ignore[attr-defined]
            if self._raw_selected_value is not None and 0 <= int(self._raw_selected_value) < len(outputs):
                chosen = self._raw_selected_value
            else:
                chosen = str(len(outputs) - 1)
            self._raw_selected_value = chosen
            select.value = chosen  # type: ignore[attr-defined]
            self._load_raw_text(int(chosen))
        except Exception:
            pass
        finally:
            self._suspend_events -= 1

    def _load_raw_text(self, idx: int, *, update_status: bool = True) -> None:
        if not (0 <= idx < len(self.engine.raw_outputs)):
            return
        item = self.engine.raw_outputs[idx]
        try:
            area = self.query_one("#raw-text")
            area.load_text(str(item.get("text", "")))  # type: ignore[attr-defined]
            if update_status:
                self.query_one("#raw-status").update(
                    f"原始输出 {idx + 1}/{len(self.engine.raw_outputs)} · 阶段 {item.get('stage', '-')} · {item.get('label', '-')} · 只读"
                )
        except Exception:
            return

    def _refresh_logs(self) -> None:
        table = self.query_one("#log-table")
        self._suspend_events += 1
        try:
            table.clear(columns=False)  # type: ignore[attr-defined]
            logs = self.engine.logs[-400:]
            for item in logs:
                ts = str(item.get("ts", ""))
                table.add_row(ts[11:19] if len(ts) >= 19 else ts, str(item.get("level", "")), _one_line(str(item.get("message", "")), 300))  # type: ignore[attr-defined]
            self._last_log_count = len(self.engine.logs)
            if table.row_count:  # type: ignore[attr-defined]
                table.move_cursor(row=table.row_count - 1)  # type: ignore[attr-defined]
        finally:
            self._suspend_events -= 1

    def _refresh_report(self) -> None:
        area = self.query_one("#report-text")
        try:
            text = build_report(self.engine.target, self.engine.findings, include_full=False)
            area.load_text(text)  # type: ignore[attr-defined]
            self.query_one("#report-status").update(
                f"Markdown 预览（默认脱敏）· 发现 {len(self.engine.findings)} 条 · 导出前会弹出路径确认"
            )
        except Exception as exc:
            area.load_text(f"报告生成失败: {exc}")  # type: ignore[attr-defined]

    def _refresh_detail(self) -> None:
        view = self.query_one("#detail-view")
        f = self._finding_map.get(self._selected_id or "")
        if not f:
            view.update("未选择 Finding。\n\n从“发现总览”或分类列表选择一行；报告导出与阶段控制见左侧/右侧标签。")
            return
        t = _Text()
        t.append(f.title + "\n")
        t.append(f"{f.category} · 置信度 {f.confidence} · 严重度 {f.severity}\n")
        t.append(f"来源: {f.source_module} / {f.source_stage} · 发现时间: {f.discovered_at} · 出现次数: {f.occurrences}\n")
        t.append("\n详情\n")
        t.append(str(f.detail) + "\n")
        if f.evidence:
            t.append("\n证据（已脱敏）\n")
            t.append(str(f.evidence) + "\n")
        if f.reproduce_cmd:
            t.append("\n复现命令\n")
            t.append(str(f.reproduce_cmd) + "\n")
        if f.tags:
            t.append("\n标签\n")
            t.append(", ".join(f.tags) + "\n")
        if f.locations:
            t.append("\n位置\n")
            for loc in f.locations[:30]:
                t.append(f"  - {loc}\n")
        if (
            self._full_display
            and self._full_display.get("placement") == "detail"
            and self._full_display.get("finding_id") == f.id
        ):
            t.append("\n完整敏感值（仅本地查看，勿外传）\n")
            t.append(str(self._full_display.get("value", "")) + "\n")
        view.update(t)

    def _update_full_buttons(self) -> None:
        selected = self._finding_map.get(self._selected_id or "")
        secret = self._finding_map.get(self._selected_secret_id or "")
        sensitive = self._finding_map.get(self._selected_sensitive_id or "")
        try:
            self.query_one("#btn-detail-full").disabled = not bool(selected and selected.full_value)  # type: ignore[attr-defined]
            self.query_one("#btn-secret-full").disabled = not bool(secret and secret.full_value and secret.category == "js_secret")  # type: ignore[attr-defined]
            self.query_one("#btn-sensitive-full").disabled = not bool(sensitive and sensitive.full_value and sensitive.category == "sensitive_pattern")  # type: ignore[attr-defined]
        except Exception:
            pass

    # ----------------------------------------------------------------- events
    def _on_button(self, bid: str) -> None:
        if self._app_closing:
            return
        if bid == "btn-quick-start":
            self._action_quick_start()
        elif bid == "btn-add-target":
            self._action_add_target()
        elif bid == "btn-save-target":
            self._action_save_target()
        elif bid == "btn-new-target":
            self._action_new_target_form()
        elif bid == "btn-resume":
            self._action_resume()
        elif bid == "btn-dorks":
            domain = self.engine.target.primary_domain if self.engine.target else self.query_one("#target-domain").value.strip()  # type: ignore[attr-defined]
            if not domain:
                self.notify("请先填写或加载主域名", severity="warning")
                return
            self.push_screen(DorkScreen(domain, dork_skeletons(domain)))
        elif bid == "btn-apply-rate":
            self._apply_rate_fields()
        elif bid == "btn-run-all":
            self._run_all_enabled()
        elif bid.startswith("btn-run-"):
            stage = bid[len("btn-run-"):]
            if stage in STAGES:
                self._request_run_stage(stage)
        elif bid == "btn-abort":
            self._abort_stage()
        elif bid == "btn-switch-fallback":
            self._confirm_manual_fallback()
        elif bid == "btn-sensitive-only":
            self._start_sensitive_only()
        elif bid == "btn-raw-search":
            self._raw_search()
        elif bid in {"btn-sensitive-full", "btn-secret-full", "btn-detail-full"}:
            self._show_full_for_button(bid)
        elif bid == "btn-report-copy":
            text = build_report(self.engine.target, self.engine.findings, include_full=False)
            self.copy_to_clipboard(text)
            self._last_action = "已复制脱敏 Markdown 报告到剪贴板"
            self.notify("已复制脱敏报告")
            self._update_bottom()
        elif bid == "btn-report-export":
            self._ask_export_path(include_full=False)
        elif bid == "btn-report-export-full":
            self._confirm_full_export()

    def _on_checkbox(self, cid: str, value: bool) -> None:
        if self._suspend_events or self._app_closing:
            return
        if cid == "chk-sensitive-probe":
            if value and not target_is_authorized(self.engine.target):
                self._suspend_events += 1
                try:
                    self.query_one("#chk-sensitive-probe").value = False  # type: ignore[attr-defined]
                finally:
                    self._suspend_events -= 1
                self.engine.options["sensitive_file_probe"] = False
                self.notify("需要授权确认：未授权时敏感文件探测不可用", severity="error")
                return
            self.engine.options["sensitive_file_probe"] = bool(value)
            if value:
                self._last_action = "敏感文件探测已勾选：将在备注阶段内显示路径列表并再次确认"
            else:
                self._last_action = "敏感文件探测已关闭"
            self._update_top()
            self._update_bottom()
        elif cid == "chk-enhance-mode":
            self.engine.options["enhance_mode"] = bool(value)
            self._last_action = "增强模式已开启" if value else "增强模式已关闭（仍可使用默认 dirsearch）"
            self._update_bottom()
        elif cid.startswith("chk-adapter-"):
            adapter_id = cid[len("chk-adapter-"):]
            adapter = self.engine.adapters.get(adapter_id)
            enabled = set(self.engine.options.get("enabled_adapters") or set())
            if value:
                if adapter is None or not adapter.available():
                    self._suspend_events += 1
                    try:
                        self.query_one(f"#{cid}").value = False  # type: ignore[attr-defined]
                    finally:
                        self._suspend_events -= 1
                    self.notify(f"{adapter_id} 不可用，无法启用", severity="warning")
                    return
                if adapter.stage in ACTIVE_STAGES and not target_is_authorized(self.engine.target):
                    self._suspend_events += 1
                    try:
                        self.query_one(f"#{cid}").value = False  # type: ignore[attr-defined]
                    finally:
                        self._suspend_events -= 1
                    self.notify("需要授权确认后才能启用主动阶段的外部工具", severity="warning")
                    return
                enabled.add(adapter_id)
                if not self.engine.options.get("enhance_mode"):
                    self.engine.options["enhance_mode"] = True
                    self._suspend_events += 1
                    try:
                        self.query_one("#chk-enhance-mode").value = True  # type: ignore[attr-defined]
                    finally:
                        self._suspend_events -= 1
            else:
                enabled.discard(adapter_id)
            self.engine.options["enabled_adapters"] = enabled
            self._last_action = f"外部增强适配器: {', '.join(sorted(enabled)) or '无'}"
            self._update_bottom()

    def _on_select_changed(self, sid: str, value: Any) -> None:
        if self._suspend_events or self._app_closing:
            return
        if value is QtSelect.NULL:
            return
        if sid == "target-select":
            target = self._targets.get(str(value))
            if target is None:
                return
            if self.engine.target is not None and self.engine.target.id == target.id:
                return
            self._load_target(target)
        elif sid in {"filter-category", "filter-source", "filter-confidence", "filter-severity"}:
            self._refresh_overview()
        elif sid == "dir-tool-select":
            self._on_directory_tool_changed(str(value))
        elif sid == "raw-select":
            idx = int(str(value))
            self._raw_selected_value = str(value)
            self._load_raw_text(idx)

    def _on_input_changed(self, iid: str) -> None:
        if self._suspend_events or self._app_closing:
            return
        if iid == "filter-search":
            self._refresh_overview()

    def _on_input_submitted(self, iid: str) -> None:
        if self._suspend_events or self._app_closing:
            return
        if iid == "quick-url":
            self._action_quick_start()

    def _load_target(self, target: Target) -> None:
        if self._stage_running:
            self.notify("阶段运行中，无法切换目标", severity="warning")
            return
        if self.engine.target is not None:
            self.engine.persist()
        data = self.engine.store.load(target.id)
        if data:
            if self.engine.load_session(data):
                target = self.engine.target or target
            else:
                self.engine.set_target(target)
        else:
            self.engine.set_target(target)
        self._ensure_authorized(self.engine.target or target)
        target = self.engine.target or target
        self._targets[target.id] = target
        self._selected_id = None
        self._selected_secret_id = None
        self._selected_sensitive_id = None
        self._full_display = None
        self._fill_target_form(target)
        self._refresh_target_select()
        self._last_action = f"已加载目标: {target.name or target.primary_domain}"
        self._refresh_all()
        self.notify(f"已切换目标: {target.name or target.primary_domain}")

    def _on_directory_tool_changed(self, value: str) -> None:
        if value == self.engine.options.get("directory_tool"):
            return
        if value == "builtin":
            self.engine.options["directory_tool"] = "builtin"
            self.engine.log("warning", "用户选择目录发现降级模式（内置字典）")
            self._last_action = "目录发现：已选择内置降级模式（显式选择）"
            self._refresh_all()
        elif value == "ffuf":
            adapter = self.engine.adapters.get("ffuf")
            if adapter is None or not adapter.available():
                self.notify("ffuf 不可用；请安装或配置 tool_paths.ffuf", severity="error", timeout=6)
                self._reset_directory_select()
                return
            self.engine.options["directory_tool"] = "ffuf"
            self._last_action = "目录发现：已选择 ffuf（dirsearch 将不执行）"
            self._refresh_all()
        elif value == "dirsearch":
            self.engine.options["directory_tool"] = "dirsearch"
            if not (self.engine.adapters.get("dirsearch") and self.engine.adapters.get("dirsearch").available()):
                self._last_action = "目录发现：dirsearch 不可用；运行阶段时会显式提示，不会静默降级"
                self.notify("dirsearch 不可用，运行目录发现时会提示降级", severity="warning", timeout=5)
            else:
                self._last_action = "目录发现：已选择 dirsearch（默认）"
            self._refresh_all()

    def _reset_directory_select(self) -> None:
        self._suspend_events += 1
        try:
            self.query_one("#dir-tool-select").value = self.engine.options.get("directory_tool", "dirsearch")  # type: ignore[attr-defined]
        except Exception:
            pass
        finally:
            self._suspend_events -= 1

    def _confirm_manual_fallback(self) -> None:
        dir_adapter = self.engine.adapters.get("dirsearch")
        if dir_adapter and dir_adapter.available():
            self.notify("dirsearch 当前可用；如需使用内置降级，请在工具选择器中选择“内置降级模式”", severity="warning", timeout=6)
            return
        body = (
            "dirsearch 不可用。\n\n切换到内置字典模式会将目录发现工具设为内置降级："
            "使用内置字典 + robots.txt Disallow + JS 提取路径，通过内置 HttpClient 发 GET（不读取响应体），"
            "继续受范围/速率/预算约束，且不递归、不跟随重定向。\n\n"
            "切换到降级模式后，运行目录发现仍会再次确认阶段。"
        )

        def callback(ok: bool | None) -> None:
            if ok:
                self.engine.options["directory_tool"] = "builtin"
                self._suspend_events += 1
                try:
                    self.query_one("#dir-tool-select").value = "builtin"  # type: ignore[attr-defined]
                except Exception:
                    pass
                finally:
                    self._suspend_events -= 1
                self.engine.log("warning", "用户确认切换到内置降级模式（目录发现）")
                self._last_action = "目录发现：已切换到内置降级模式"
                self._refresh_all()
            else:
                self._last_action = "保持 dirsearch，未切换降级"
                self._update_bottom()

        self.push_screen(
            ConfirmScreen(
                "切换到目录发现降级模式？",
                body,
                confirm_label="切换到内置降级",
                cancel_label="取消",
                confirm_variant="warning",
            ),
            callback=callback,
        )

    def _start_sensitive_only(self) -> None:
        target = self.engine.target
        if target is None or not target_is_authorized(target):
            self.notify("需要授权确认：未授权时敏感文件探测不可用", severity="error")
            return
        if self._stage_running:
            self.notify("当前已有阶段在运行", severity="warning")
            return
        self.engine.options["sensitive_file_probe"] = True
        self._suspend_events += 1
        try:
            self.query_one("#chk-sensitive-probe").value = True  # type: ignore[attr-defined]
        except Exception:
            pass
        finally:
            self._suspend_events -= 1
        self._request_run_stage(
            "notes",
            extra_note="将从“敏感文件探测”按钮触发：先确认备注阶段，然后在阶段内显示探测路径列表并再次确认。",
        )

    # --------------------------------------------------------------- selection
    def _find_finding(self, fid: str) -> Finding | None:
        if not fid:
            return None
        return self._finding_map.get(fid)

    def _handle_table_row(self, table: QtTable, row: int) -> None:
        if self._app_closing:
            return
        table_id = table.id
        if table_id in {"blocked-table", "log-table"}:
            return
        if not (0 <= row < len(table.keys)):
            return
        fid = table.keys[row]
        finding = self._find_finding(fid)
        if finding is None:
            return
        self._select_common(finding, table_id=table_id)
        self._sync_table_cursors(fid)

    def _sync_table_cursors(self, fid: str) -> None:
        targets = [
            ("overview-table", self._selected_id),
            ("domains-table", self._selected_id),
            ("dns-table", self._selected_id),
            ("services-table", self._selected_id),
            ("tls-table", self._selected_id),
            ("paths-table", self._selected_id),
            ("tech-table", self._selected_id),
            ("notes-table", self._selected_id),
            ("secret-table", self._selected_secret_id),
            ("sensitive-table", self._selected_sensitive_id),
            ("errors-table", self._selected_id),
        ]
        for table_id, wanted in targets:
            try:
                table = self.query_one(f"#{table_id}")
                for idx, key in enumerate(table.keys):  # type: ignore[attr-defined]
                    if str(key) == str(wanted):
                        table.move_cursor(row=idx)  # type: ignore[attr-defined]
                        break
            except Exception:
                continue

    # -------------------------------------------------------------- full values
    def _show_full_for_button(self, button_id: str) -> None:
        if button_id == "btn-detail-full":
            fid = self._selected_id
            placement = "detail"
        elif button_id == "btn-secret-full":
            fid = self._selected_secret_id
            placement = "secret"
        else:
            fid = self._selected_sensitive_id
            placement = "sensitive"
        finding = self._finding_map.get(fid or "")
        if finding is None or not finding.full_value:
            self.notify("完整值不可用（可能未匹配到值，或会话从磁盘恢复后未保留完整值）", severity="warning", timeout=5)
            return
        warning = (
            "即将显示完整敏感值。\n\n"
            f"Finding: {finding.title}\n"
            "完整值可能包含密钥/凭据/个人信息，仅限本地查看，请勿外传或写入未授权位置。\n\n"
            "确认显示吗？"
        )

        def callback(ok: bool | None) -> None:
            if not ok:
                self._last_action = "已取消显示完整敏感值"
                self._update_bottom()
                return
            self._full_display = {"finding_id": finding.id, "placement": placement, "value": finding.full_value}
            self._last_action = "已显示完整敏感值（仅本地查看，勿外传）"
            self._refresh_detail()
            self._refresh_sensitive_views()
            self._refresh_notes_view()
            self.notify("仅本地查看，勿外传", severity="warning", timeout=5)
            self._update_bottom()

        self.push_screen(
            ConfirmScreen(
                "二次确认：显示完整敏感值",
                warning,
                confirm_label="确认显示",
                cancel_label="取消",
                confirm_variant="warning",
            ),
            callback=callback,
        )

    # --------------------------------------------------------------- raw search
    def _raw_search(self) -> None:
        query = self.query_one("#raw-search").value.strip()  # type: ignore[attr-defined]
        if not query:
            return
        area: QPlainTextEdit = self.query_one("#raw-text")  # type: ignore[assignment]
        status = self.query_one("#raw-status")
        if not area.find(query):
            cursor = area.textCursor()
            cursor.movePosition(QTextCursor.MoveOperation.Start)
            area.setTextCursor(cursor)
            if not area.find(query):
                status.update(f"未找到: {query}")
                return
        cursor = area.textCursor()
        line_no = cursor.blockNumber() + 1
        col = cursor.positionInBlock() - len(query) + 1
        status.update(f"找到: 第 {line_no} 行，第 {max(1, col)} 列 — {query}")

    # ------------------------------------------------------------------ report
    def _ask_export_path(self, *, include_full: bool) -> None:
        domain = (self.engine.target.primary_domain if self.engine.target else "target") or "target"
        safe_domain = re.sub(r"[^A-Za-z0-9._-]+", "_", domain)[:60]
        default_name = f"recon-report-{safe_domain}-{time.strftime('%Y%m%d-%H%M%S')}.md"
        export_base = _export_base_dir()
        default_path = str((export_base / default_name).resolve())
        note = (
            "将写入完整报告（可能含完整敏感值），请妥善保管。"
            if include_full
            else "将写入默认脱敏报告。"
        )
        base_label = "导出目录" if os.environ.get("CLAUD_TOOLBOX_EXPORT_DIR") else "当前目录"
        screen = PromptScreen(
            "导出报告到文件",
            f"{note}\n请输入目标路径（绝对路径或相对{base_label}）。",
            value=default_path,
            confirm_label="导出",
        )

        def callback(value: str | None) -> None:
            if not value:
                self._last_action = "已取消报告导出"
                self._update_bottom()
                return
            path = Path(value).expanduser()
            if not path.is_absolute():
                path = (export_base / path).resolve()
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                report = build_report(self.engine.target, self.engine.findings, include_full=include_full)
                path.write_text(report, encoding="utf-8")
            except OSError as exc:
                self.notify(f"导出失败: {exc}", severity="error", timeout=7)
                self._last_action = f"报告导出失败: {exc}"
                self._update_bottom()
                return
            self._last_action = f"报告已导出: {path}"
            self.notify(f"报告已导出到 {path}", timeout=6)
            self.query_one("#report-status").update(
                f"{'完整（含敏感值）' if include_full else '脱敏'}报告已导出: {path}"
            )
            self._update_bottom()

        self.push_screen(screen, callback=callback)

    def _confirm_full_export(self) -> None:
        body = (
            "“导出完整”会把当前进程内存中仍然保留的完整敏感值（密钥/凭据/个人信息）写入报告文件。\n\n"
            "完整值不会在会话恢复后重建，也不应外传。请确认目标已授权、导出位置安全，并接受风险。"
        )

        def callback(ok: bool | None) -> None:
            if ok:
                self._ask_export_path(include_full=True)
            else:
                self._last_action = "已取消导出完整报告"
                self._update_bottom()

        self.push_screen(
            ConfirmScreen(
                "二次确认：导出完整报告",
                body,
                confirm_label="我确认，继续选择路径",
                cancel_label="取消",
                confirm_variant="warning",
            ),
            callback=callback,
        )

    # ---------------------------------------------------------------- actions
    def action_escape_action(self) -> None:
        if self._dialog is not None:
            self.reject_dialog()
            return
        self._abort_stage()

    def action_quit_action(self) -> None:
        if self._stage_running:
            self.notify("阶段运行中：请先按 Esc 中止，再退出", severity="warning", timeout=5)
            return
        self._app_closing = True
        self._persist_on_close()
        self.close()

    def _persist_on_close(self) -> None:
        try:
            if self.engine.target is not None:
                self.engine.persist()
        except Exception:
            pass

    def closeEvent(self, event) -> None:  # noqa: N802
        self._app_closing = True
        if self._stage_running:
            try:
                self.engine.abort()
            except Exception:
                pass
        self._persist_on_close()
        event.accept()


ReconApp = ReconGuiApp
