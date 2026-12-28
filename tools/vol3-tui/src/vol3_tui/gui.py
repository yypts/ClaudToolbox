"""Qt 6 (PySide6) desktop GUI for vol3-tui."""

from __future__ import annotations

import ctypes
import os
import queue
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Sequence


def _preload_qt_glib() -> None:
    """Preload bundled glib/gthread/pcre2 if the system lacks them.

    PySide6's Qt core/gui/platform plugins link against libglib-2.0 and
    libgthread-2.0.  Some minimal/container hosts do not ship those system
    libraries, so ship small compatible copies under ``_qtlibs`` and load them
    with RTLD_GLOBAL before importing Qt.
    """
    libs = Path(__file__).resolve().parent / "_qtlibs"
    mode = getattr(ctypes, "RTLD_GLOBAL", 0)
    for name in ("libpcre2-8.so.0", "libglib-2.0.so.0", "libgthread-2.0.so.0"):
        try:
            # Prefer the system library when available; fall back to the bundled copy.
            ctypes.CDLL(name, mode=mode)
            continue
        except OSError:
            pass
        path = libs / name
        if not path.is_file():
            continue
        try:
            ctypes.CDLL(str(path), mode=mode)
        except OSError:
            pass


_preload_qt_glib()

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QCompleter,
    QDialog,
    QDialogButtonBox,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from .config import ENGINE_VOL2, ENGINE_VOL3, AppConfig
from .controller import HELP_TEXT, Vol3Controller
from .plugin_catalog import PluginInfo
from .volatility_service import ParameterError, ParameterSpec, parse_form_values, parameter_initial_value
from .workers import PluginJob

BG = "#0b1220"
PANEL = "#0f172a"
CARD = "#111827"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
ACCENT = "#7dd3fc"
OK = "#4ade80"
WARN = "#fbbf24"
ERR = "#f87171"

FONT_SCALE_ENV = ("GUI_FONT_SCALE", "TUI_FONT_SCALE", "CTK_FONT_SCALE")
BASE_FONT_PT = 10.0


def _parse_scale(raw: str | None, minimum: float, maximum: float) -> float | None:
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        value = float(text[:-1].strip()) / 100.0 if text.endswith("%") else float(text)
    except ValueError:
        return None
    if value <= 0:
        return None
    return max(minimum, min(maximum, value))


def _ensure_qapp() -> QApplication:
    app = QApplication.instance()
    if app is not None:
        return app
    # Respect GUI_SCALE before QApplication creation; Qt 6 handles system DPI
    # automatically (QT_SCALE_FACTOR / Wayland / Windows / macOS).
    scale = _parse_scale(os.environ.get("GUI_SCALE"), 0.5, 4.0)
    if scale is not None and "QT_SCALE_FACTOR" not in os.environ:
        os.environ["QT_SCALE_FACTOR"] = f"{scale:g}"
    try:
        from PySide6.QtGui import QGuiApplication

        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
    except Exception:
        pass
    app = QApplication(sys.argv[:1] or ["vol3-tui"])
    app.setStyle("Fusion")
    from PySide6.QtGui import QColor, QPalette

    palette = app.palette()
    for role, color in (
        (QPalette.ColorRole.Window, BG),
        (QPalette.ColorRole.WindowText, TEXT),
        (QPalette.ColorRole.Base, BG),
        (QPalette.ColorRole.AlternateBase, PANEL),
        (QPalette.ColorRole.ToolTipBase, CARD),
        (QPalette.ColorRole.ToolTipText, TEXT),
        (QPalette.ColorRole.Text, TEXT),
        (QPalette.ColorRole.Button, PANEL),
        (QPalette.ColorRole.ButtonText, TEXT),
        (QPalette.ColorRole.BrightText, ERR),
        (QPalette.ColorRole.Link, ACCENT),
        (QPalette.ColorRole.Highlight, "#1d4ed8"),
        (QPalette.ColorRole.HighlightedText, "#ffffff"),
        (QPalette.ColorRole.PlaceholderText, MUTED),
        (QPalette.ColorRole.Dark, BG),
        (QPalette.ColorRole.Light, "#334155"),
        (QPalette.ColorRole.Mid, "#22304a"),
        (QPalette.ColorRole.Midlight, PANEL),
        (QPalette.ColorRole.Shadow, "#020617"),
    ):
        palette.setColor(role, QColor(color))
    for role in (
        QPalette.ColorRole.Text,
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.ButtonText,
        QPalette.ColorRole.PlaceholderText,
    ):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor("#64748b"))
    app.setPalette(palette)
    return app


def _stylesheet(font_pt: float) -> str:
    return f"""
    QMainWindow, QDialog {{ background: {BG}; }}
    QWidget {{ color: {TEXT}; font-size: {font_pt:.1f}pt; background: transparent; }}
    QToolTip {{ background: {CARD}; color: {TEXT}; border: 1px solid #334155; padding: 4px; }}
    QMenuBar, QMenu, QStatusBar {{ background: {PANEL}; color: {TEXT}; }}
    QStatusBar::item {{ border: none; }}
    QMenu::item:selected {{ background: #1d4ed8; color: #ffffff; }}
    QMenu::separator {{ height: 1px; background: #22304a; margin: 4px 8px; }}
    QFrame#panel {{ background: {PANEL}; border: 1px solid #22304a; border-radius: 8px; }}
    QFrame#detailsPanel {{ background: {PANEL}; border: 1px solid #22304a; border-radius: 6px; }}
    QGroupBox {{ border: 1px solid #2b3b57; border-radius: 6px; margin-top: 12px; padding-top: 10px; }}
    QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 6px; color: {ACCENT}; font-weight: bold; }}
    QPushButton {{ background: {CARD}; border: 1px solid #2b3b57; border-radius: 5px; padding: 5px 10px; text-align: center; }}
    QPushButton:hover {{ background: #1e293b; border-color: #3b82f6; }}
    QPushButton:pressed {{ background: #172554; }}
    QPushButton:focus {{ border: 1px solid {ACCENT}; }}
    QPushButton:disabled {{ color: #64748b; border-color: #1e293b; background: #0d1524; }}
    QPushButton#primary {{ background: #1d4ed8; border-color: #3b82f6; font-weight: bold; }}
    QPushButton#primary:hover {{ background: #2563eb; }}
    QPushButton#danger {{ background: #b91c1c; border-color: #dc2626; }}
    QPushButton#danger:hover {{ background: #dc2626; }}
    QPushButton#danger:disabled {{ background: #3b1212; border-color: #1e293b; }}
    QPushButton#selected {{ background: #1d4ed8; border-color: #60a5fa; }}
    QLineEdit, QPlainTextEdit, QTextEdit, QListWidget, QTableWidget, QComboBox {{
        background: #0b1220; border: 1px solid #2b3b57; border-radius: 5px;
        selection-background-color: #1d4ed8; selection-color: #ffffff; padding: 3px;
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QListWidget:focus, QTableWidget:focus, QComboBox:focus {{
        border-color: {ACCENT};
    }}
    QPlainTextEdit, QTextEdit {{ font-family: "DejaVu Sans Mono", monospace; }}
    QListWidget {{ outline: none; }}
    QListWidget::item {{ padding: 5px 7px; border-radius: 4px; margin: 1px 0; }}
    QListWidget::item:hover {{ background: #1e293b; }}
    QListWidget::item:selected {{ background: #1d4ed8; color: #ffffff; border: 1px solid #60a5fa; }}
    QTableWidget {{ gridline-color: #1e293b; alternate-background-color: #0f172a; outline: none; }}
    QTableWidget::item {{ padding: 3px 6px; }}
    QTableWidget::item:selected {{ background: #1d4ed8; color: #ffffff; }}
    QHeaderView::section {{ background: {CARD}; color: {ACCENT}; border: 1px solid #22304a; padding: 5px; font-weight: bold; }}
    QTabWidget::pane {{ border: 1px solid #22304a; border-radius: 6px; top: -1px; background: {PANEL}; }}
    QTabBar::tab {{ background: {CARD}; padding: 5px 14px; border: 1px solid #22304a; border-bottom: none; border-top-left-radius: 5px; border-top-right-radius: 5px; }}
    QTabBar::tab:selected {{ background: #1d4ed8; color: #ffffff; }}
    QTabBar::tab:hover {{ background: #1e293b; }}
    QProgressBar {{ background: {CARD}; border: 1px solid #2b3b57; border-radius: 5px; text-align: center; height: 18px; }}
    QProgressBar::chunk {{ background: #2563eb; border-radius: 4px; }}
    QScrollArea {{ border: none; background: transparent; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}
    QAbstractScrollArea::corner {{ background: {PANEL}; }}
    QTableCornerButton::section {{ background: {CARD}; border: 1px solid #22304a; }}
    QScrollBar:vertical {{ background: {PANEL}; width: 10px; margin: 0; }}
    QScrollBar::handle:vertical {{ background: #334155; border-radius: 5px; min-height: 24px; }}
    QScrollBar::handle:vertical:hover {{ background: #475569; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
    QCheckBox::indicator {{ width: 16px; height: 16px; }}
    QLabel#sectionTitle {{ color: {ACCENT}; font-weight: bold; }}
    QLabel#muted {{ color: {MUTED}; }}
    """

def _clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.deleteLater()
        else:
            child = item.layout()
            if child is not None:
                _clear_layout(child)


class ParameterDialog(QDialog):
    """Generated parameter form with optional presets."""

    def __init__(
        self,
        parent,
        controller: Vol3Controller,
        plugin: PluginInfo | None,
        specs: Sequence[ParameterSpec],
        *,
        title: str,
        subtitle: str,
    ) -> None:
        super().__init__(parent)
        self.controller = controller
        self.plugin = plugin
        self.specs = list(specs)
        self._widgets: dict[str, QWidget] = {}
        self._presets_enabled = controller.presets_enabled(plugin, specs)
        self._delete_armed: str | None = None
        self.result_values: dict[str, Any] | None = None
        self.setWindowTitle(title)
        self.setModal(True)
        self.resize(680, 720)
        layout = QVBoxLayout(self)
        title_label = QLabel(title)
        title_label.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(title_label)
        sub = QLabel(subtitle)
        sub.setWordWrap(True)
        sub.setStyleSheet(f"color: {MUTED};")
        layout.addWidget(sub)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        self._form_layout = QVBoxLayout(container)
        self._form_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        scroll.setWidget(container)
        layout.addWidget(scroll, 1)

        if self._presets_enabled and plugin is not None:
            self._build_presets(container)

        if not specs:
            empty = QLabel("该插件没有可配置的简单参数，直接运行即可。")
            empty.setStyleSheet(f"color: {MUTED};")
            self._form_layout.addWidget(empty)

        for spec in specs:
            badge = "必填" if spec.required else "可选"
            label = QLabel(f"{spec.name}  [{badge}]  {spec.kind}")
            label.setStyleSheet("font-weight: bold;")
            self._form_layout.addWidget(label)
            if spec.description and spec.description != spec.name:
                desc = QLabel(spec.description)
                desc.setWordWrap(True)
                desc.setStyleSheet(f"color: {MUTED};")
                self._form_layout.addWidget(desc)
            if spec.kind == "bool":
                widget = QCheckBox("启用")
                widget.setChecked(bool(parameter_initial_value(spec)))
            elif spec.kind == "choice":
                widget = QComboBox()
                if spec.optional:
                    widget.addItem("（不设置）", None)
                for choice in spec.choices:
                    widget.addItem(str(choice), str(choice))
                initial = parameter_initial_value(spec)
                if initial is not None:
                    index = widget.findText(str(initial))
                    if index >= 0:
                        widget.setCurrentIndex(index)
            else:
                widget = QLineEdit()
                widget.setText(controller.initial_text(spec))
            self._widgets[spec.name] = widget
            self._form_layout.addWidget(widget)

        self.error_label = QLabel("")
        self.error_label.setStyleSheet(f"color: {ERR};")
        self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)
        buttons = QDialogButtonBox()
        cancel_btn = buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        run_btn = buttons.addButton("运行", QDialogButtonBox.ButtonRole.AcceptRole)
        run_btn.setObjectName("primary")
        cancel_btn.clicked.connect(self.reject)
        run_btn.clicked.connect(self._submit)
        layout.addWidget(buttons)

    def _build_presets(self, container: QWidget) -> None:
        box = QGroupBox("参数预设")
        grid = QGridLayout(box)
        hint = QLabel("按当前引擎和插件保存；写入配置目录的 presets.json。")
        hint.setStyleSheet(f"color: {MUTED};")
        hint.setWordWrap(True)
        grid.addWidget(hint, 0, 0, 1, 4)
        self.preset_combo = QComboBox()
        grid.addWidget(self.preset_combo, 1, 0, 1, 4)
        load_btn = QPushButton("加载")
        load_btn.clicked.connect(self._load_preset)
        delete_btn = QPushButton("删除")
        delete_btn.clicked.connect(self._delete_preset)
        grid.addWidget(load_btn, 2, 0)
        grid.addWidget(delete_btn, 2, 1)
        self.preset_name = QLineEdit()
        self.preset_name.setPlaceholderText("新预设名称")
        grid.addWidget(self.preset_name, 3, 0, 1, 4)
        save_btn = QPushButton("保存当前参数")
        save_btn.setObjectName("primary")
        save_btn.clicked.connect(self._save_preset)
        grid.addWidget(save_btn, 4, 0, 1, 4)
        self.preset_message = QLabel("")
        self.preset_message.setWordWrap(True)
        grid.addWidget(self.preset_message, 5, 0, 1, 4)
        self.preset_combo.currentIndexChanged.connect(lambda _i: setattr(self, "_delete_armed", None))
        self._refresh_presets()
        self._form_layout.addWidget(box)

    def _refresh_presets(self, selected: str = "") -> None:
        self.preset_combo.clear()
        self.preset_combo.addItem("（无预设）", "")
        if self.plugin is None:
            return
        for name in self.controller.preset_names(self.plugin):
            self.preset_combo.addItem(name, name)
        if selected:
            index = self.preset_combo.findData(selected)
            if index >= 0:
                self.preset_combo.setCurrentIndex(index)

    def _preset_message(self, text: str, ok: bool = False) -> None:
        self.preset_message.setStyleSheet(f"color: {OK if ok else ERR};")
        self.preset_message.setText(text)

    def _collect_raw(self) -> dict[str, Any]:
        raw: dict[str, Any] = {}
        for spec in self.specs:
            widget = self._widgets.get(spec.name)
            if widget is None:
                continue
            if isinstance(widget, QCheckBox):
                raw[spec.name] = bool(widget.isChecked())
            elif isinstance(widget, QComboBox):
                raw[spec.name] = widget.currentData()
            elif isinstance(widget, QLineEdit):
                raw[spec.name] = widget.text()
        return raw

    def _apply_values(self, values: dict[str, Any]) -> None:
        try:
            parsed = parse_form_values(self.specs, values)
        except ParameterError as exc:
            self._preset_message(f"预设无法应用: {exc}")
            return
        for spec in self.specs:
            widget = self._widgets.get(spec.name)
            if widget is None:
                continue
            if isinstance(widget, QCheckBox):
                widget.setChecked(bool(parsed.get(spec.name, False)))
            elif isinstance(widget, QComboBox):
                if spec.name in parsed:
                    idx = widget.findData(str(parsed[spec.name]))
                    if idx >= 0:
                        widget.setCurrentIndex(idx)
                else:
                    initial = parameter_initial_value(spec)
                    idx = 0 if initial is None else widget.findData(str(initial))
                    widget.setCurrentIndex(max(0, idx))
            elif isinstance(widget, QLineEdit):
                if spec.name in parsed:
                    value = parsed[spec.name]
                    if spec.kind == "bytes" and isinstance(value, (bytes, bytearray)):
                        text = bytes(value).hex()
                    elif spec.kind == "list" and isinstance(value, (list, tuple)):
                        text = ", ".join(
                            bytes(item).hex() if isinstance(item, (bytes, bytearray)) else str(item)
                            for item in value
                        )
                    else:
                        text = str(value)
                else:
                    text = self.controller.initial_text(spec)
                widget.setText(text)

    def _load_preset(self) -> None:
        if self.plugin is None:
            return
        name = self.preset_combo.currentData()
        if not name:
            self._preset_message("请先选择一个预设。")
            return
        try:
            values = self.controller.preset_load(self.plugin, name)
        except Exception as exc:
            self._preset_message(f"读取预设失败: {exc}")
            return
        if values is None:
            self._refresh_presets()
            self._preset_message("预设不存在或已被删除。")
            return
        self._apply_values(values)
        self._delete_armed = None
        self.error_label.setText("")
        self._preset_message(f"已加载预设: {name}", ok=True)

    def _save_preset(self) -> None:
        if self.plugin is None:
            return
        raw = self._collect_raw()
        try:
            parse_form_values(self.specs, raw)
        except ParameterError as exc:
            self._preset_message(f"无法保存预设: {exc}")
            return
        try:
            saved = self.controller.preset_save(self.plugin, self.preset_name.text(), raw)
        except Exception as exc:
            self._preset_message(str(exc))
            return
        self._delete_armed = None
        self._refresh_presets(saved)
        self.preset_name.setText("")
        self._preset_message(f"已保存预设: {saved}", ok=True)

    def _delete_preset(self) -> None:
        if self.plugin is None:
            return
        name = self.preset_combo.currentData()
        if not name:
            self._preset_message("请先选择一个预设。")
            return
        if self._delete_armed != name:
            self._delete_armed = name
            self._preset_message(f"再次点击“删除”确认删除预设: {name}")
            return
        self._delete_armed = None
        try:
            deleted = self.controller.preset_delete(self.plugin, name)
        except Exception as exc:
            self._preset_message(str(exc))
            return
        if not deleted:
            self._refresh_presets()
            self._preset_message("预设不存在或已被删除。")
            return
        self._refresh_presets()
        self._preset_message(f"已删除预设: {name}", ok=True)

    def _submit(self) -> None:
        raw = self._collect_raw()
        try:
            parsed = parse_form_values(self.specs, raw)
        except ParameterError as exc:
            self.error_label.setText(str(exc))
            return
        self.result_values = parsed
        self.accept()


class Vol3GuiApp(QMainWindow):
    """Offline memory-analysis workbench built with Qt 6 (PySide6)."""

    def __init__(
        self,
        *,
        image_path: Path | str,
        config: AppConfig,
        config_path: Path | str,
        startup_warnings: Sequence[str] = (),
        download_symbols: bool | None = None,
    ) -> None:
        self._qapp = _ensure_qapp()
        super().__init__()
        self.controller = Vol3Controller(
            image_path=image_path,
            config=config,
            config_path=config_path,
            startup_warnings=startup_warnings,
            download_symbols=download_symbols,
        )
        self._syncing = False
        self._bootstrap_thread: threading.Thread | None = None
        self._bootstrap_generation = 0
        self._job_thread: threading.Thread | None = None
        self._job_queue: queue.Queue = queue.Queue()
        self._job_poll_timer: QTimer | None = None
        self._form_request = 0
        self._specs_queue: queue.Queue = queue.Queue()
        self._specs_timer: QTimer | None = None
        self._specs_thread: threading.Thread | None = None
        self._profile_prompted_generation = -1
        self._symbol_thread: threading.Thread | None = None
        self._export_thread: threading.Thread | None = None
        self._selected_col = 0
        self._rendered_headers: list[str] | None = None
        self._syncing_lists = False
        self._quick_plugins: list[PluginInfo] = []
        self._all_plugins: list[PluginInfo] = []
        self._font_scale = _parse_scale(
            next((os.environ.get(name) for name in FONT_SCALE_ENV if os.environ.get(name)), None),
            0.6, 3.0,
        ) or 1.0
        self.setWindowTitle("Vol3 TUI — " + Path(image_path).name)
        self.resize(1580, 960)
        self._build_ui()
        self._apply_styles()
        self._bind_shortcuts()
        self._startup()

    # ------------------------------------------------------------------ style
    def _apply_styles(self) -> None:
        self._qapp.setStyleSheet(_stylesheet(BASE_FONT_PT * self._font_scale))
        self._update_table_metrics()

    def _update_table_metrics(self) -> None:
        try:
            fm = self.table.fontMetrics()
            height = max(20, int(fm.height() + 8))
            for row in range(self.table.rowCount()):
                self.table.setRowHeight(row, height)
        except Exception:
            pass

    def _change_font(self, delta: float | None = None, reset: bool = False) -> None:
        if reset:
            self._font_scale = 1.0
        elif delta is not None:
            self._font_scale = round(
                max(0.6, min(3.0, self._font_scale + delta)) * 10
            ) / 10
        self._apply_styles()

    # ------------------------------------------------------------------ layout
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(8, 6, 8, 8)
        outer.setSpacing(6)

        # top bar -----------------------------------------------------------
        top = QHBoxLayout()
        title = QLabel("Vol3 TUI")
        title.setStyleSheet(f"color: {ACCENT}; font-size: 14pt; font-weight: bold;")
        top.addWidget(title)
        self.title_label = QLabel("")
        self.title_label.setStyleSheet("font-weight: bold;")
        top.addWidget(self.title_label, 1)
        top.addWidget(self._button("帮助 F1", self.show_help))
        self.logs_button = self._button("日志", self.toggle_logs)
        top.addWidget(self.logs_button)
        top.addWidget(self._button("退出 Ctrl+Q", self.close))
        outer.addLayout(top)

        # main splitter -----------------------------------------------------
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        self.splitter = splitter
        outer.addWidget(splitter, 1)

        # sidebar -----------------------------------------------------------
        sidebar = QFrame()
        sidebar.setObjectName("panel")
        sidebar.setMinimumWidth(340)
        side_layout = QVBoxLayout(sidebar)
        side_layout.setContentsMargins(8, 8, 8, 8)
        side_layout.setSpacing(6)
        engine_row = QHBoxLayout()
        engine_row.addWidget(QLabel("引擎"))
        self.engine_combo = QComboBox()
        self.engine_combo.addItem("Volatility 3", ENGINE_VOL3)
        self.engine_combo.addItem("Volatility 2", ENGINE_VOL2)
        self.engine_combo.currentIndexChanged.connect(self._on_engine_changed)
        engine_row.addWidget(self.engine_combo, 1)
        side_layout.addLayout(engine_row)

        self.vol2_bar = QWidget()
        vol2_layout = QVBoxLayout(self.vol2_bar)
        vol2_layout.setContentsMargins(0, 0, 0, 0)
        vol2_layout.setSpacing(4)
        profile_row = QHBoxLayout()
        profile_row.addWidget(QLabel("Profile"))
        self.vol2_profile_combo = QComboBox()
        self.vol2_profile_combo.setEditable(True)
        self.vol2_profile_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        line_edit = self.vol2_profile_combo.lineEdit()
        line_edit.setPlaceholderText("如 Win7SP1x64（可从下拉列表选择）")
        line_edit.setClearButtonEnabled(True)
        self.vol2_profile_combo.editTextChanged.connect(self._on_profile_edited)
        profile_row.addWidget(self.vol2_profile_combo, 1)
        vol2_layout.addLayout(profile_row)
        self.vol2_actions = QWidget()
        vol2_actions = QHBoxLayout(self.vol2_actions)
        vol2_actions.setContentsMargins(0, 0, 0, 0)
        self.profile_pick_button = self._button("内置 Profile…", self.open_profile_picker)
        self.vol2_advanced_button = self._button("全局选项…", self.open_vol2_advanced)
        vol2_actions.addWidget(self.profile_pick_button)
        vol2_actions.addWidget(self.vol2_advanced_button)
        vol2_layout.addWidget(self.vol2_actions)
        self.vol2_hint = QLabel("Vol2 大多数插件需要 Profile；留空时启动后会自动弹出选择器。")
        self.vol2_hint.setWordWrap(True)
        self.vol2_hint.setStyleSheet(f"color: {MUTED};")
        vol2_layout.addWidget(self.vol2_hint)
        side_layout.addWidget(self.vol2_bar)

        self.image_info_label = QLabel("")
        self.image_info_label.setWordWrap(True)
        self.image_info_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        side_layout.addWidget(self.image_info_label)

        self.plugin_tabs = QTabWidget()
        quick_tab = QWidget()
        quick_layout = QVBoxLayout(quick_tab)
        quick_layout.setContentsMargins(4, 6, 4, 4)
        quick_layout.setSpacing(4)
        hint = QLabel("单击选择插件，双击 / Enter / F5 配置参数并运行")
        hint.setStyleSheet(f"color: {MUTED};")
        hint.setWordWrap(True)
        quick_layout.addWidget(hint)
        self.quick_list = QListWidget()
        self.quick_list.setUniformItemSizes(True)
        self.quick_list.setAlternatingRowColors(False)
        self.quick_list.currentItemChanged.connect(self._on_quick_current_item)
        self.quick_list.itemDoubleClicked.connect(self._on_plugin_item_activated)
        self.quick_list.itemActivated.connect(self._on_plugin_item_activated)
        quick_layout.addWidget(self.quick_list, 1)
        self.plugin_tabs.addTab(quick_tab, "快捷")

        all_tab = QWidget()
        all_layout = QVBoxLayout(all_tab)
        all_layout.setContentsMargins(4, 6, 4, 4)
        all_layout.setSpacing(4)
        self.plugin_filter_edit = QLineEdit()
        self.plugin_filter_edit.setPlaceholderText("过滤名称或描述（实时）")
        self.plugin_filter_edit.setClearButtonEnabled(True)
        self.plugin_filter_edit.textChanged.connect(self._on_plugin_filter)
        all_layout.addWidget(self.plugin_filter_edit)
        self.category_combo = QComboBox()
        self.category_combo.currentIndexChanged.connect(self._on_category)
        all_layout.addWidget(self.category_combo)
        self.all_count_label = QLabel("")
        self.all_count_label.setStyleSheet(f"color: {MUTED};")
        all_layout.addWidget(self.all_count_label)
        self.all_list = QListWidget()
        self.all_list.setUniformItemSizes(True)
        self.all_list.currentItemChanged.connect(self._on_all_current_item)
        self.all_list.itemDoubleClicked.connect(self._on_plugin_item_activated)
        self.all_list.itemActivated.connect(self._on_plugin_item_activated)
        all_layout.addWidget(self.all_list, 1)
        self.plugin_tabs.addTab(all_tab, "全部")
        side_layout.addWidget(self.plugin_tabs, 1)
        splitter.addWidget(sidebar)

        # workspace ---------------------------------------------------------
        workspace = QFrame()
        workspace.setObjectName("panel")
        ws_layout = QVBoxLayout(workspace)
        ws_layout.setContentsMargins(8, 8, 8, 8)
        ws_layout.setSpacing(4)

        bar = QHBoxLayout()
        self.current_plugin_label = QLabel("未选择插件")
        self.current_plugin_label.setStyleSheet("font-weight: bold;")
        self.current_plugin_label.setToolTip("当前选中的插件；双击左侧插件列表或按 F5 运行")
        bar.addWidget(self.current_plugin_label, 1)
        self.run_button = self._button("▶ 运行 F5", self.run_plugin, primary=True)
        self.cancel_button = self._button("■ 取消 F6", self.cancel_plugin, danger=True)
        self.export_button = self._button("导出 F2", self.export_results)
        self.download_button = self._button("符号下载 F8", self.toggle_download_symbols)
        self.symbols_button = self._button("符号目录 F9", self.open_symbol_dirs)
        self.run_button.setToolTip("打开当前插件的参数表单并后台运行（也可双击左侧插件）")
        self.cancel_button.setToolTip("终止正在运行的插件子进程")
        self.export_button.setToolTip("把当前结果导出为 CSV / JSON（后台写入，可取消）")
        self.download_button.setToolTip("切换本次会话的 Volatility 3 符号联网下载模式")
        self.symbols_button.setToolTip("编辑额外的本地 ISF 符号目录")
        for widget in (
            self.run_button, self.cancel_button, self.export_button,
            self.download_button, self.symbols_button,
        ):
            bar.addWidget(widget)
        ws_layout.addLayout(bar)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        ws_layout.addWidget(self.progress_bar)
        self.progress_label = QLabel("初始化…")
        self.progress_label.setStyleSheet(f"color: {MUTED};")
        ws_layout.addWidget(self.progress_label)

        toolbar = QHBoxLayout()
        self.results_title = QLabel("结果")
        self.results_title.setStyleSheet("font-weight: bold;")
        toolbar.addWidget(self.results_title)
        self.result_filter_edit = QLineEdit()
        self.result_filter_edit.setPlaceholderText("过滤当前结果（Ctrl+F）")
        self.result_filter_edit.textChanged.connect(self._on_result_filter)
        toolbar.addWidget(self.result_filter_edit, 1)
        self.page_prev_button = self._button("上页", self.previous_page)
        self.page_info = QLabel("1/1")
        self.page_info.setStyleSheet(f"color: {MUTED};")
        self.page_next_button = self._button("下页", self.next_page)
        self.result_count = QLabel("等待运行插件")
        self.result_count.setStyleSheet(f"color: {MUTED};")
        self.copy_cell_button = self._button("复制单元格 F4", self.copy_current_cell)
        self.copy_cell_button.setToolTip("复制结果表格中当前单元格（也可 Ctrl+C）")
        for widget in (
            self.page_prev_button, self.page_info, self.page_next_button, self.result_count,
            self.copy_cell_button,
        ):
            toolbar.addWidget(widget)
        ws_layout.addLayout(toolbar)

        self.table = QTableWidget()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().sectionClicked.connect(self._on_header_clicked)
        self.table.currentCellChanged.connect(self._on_current_cell_changed)
        self.table.cellClicked.connect(self._on_cell_clicked)
        ws_layout.addWidget(self.table, 1)

        details_frame = QFrame()
        details_frame.setObjectName("detailsPanel")
        details_layout = QVBoxLayout(details_frame)
        details_layout.setContentsMargins(6, 4, 6, 4)
        self.details_title = QLabel("行详情")
        self.details_title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        details_layout.addWidget(self.details_title)
        self.details_box = QPlainTextEdit()
        self.details_box.setReadOnly(True)
        self.details_box.setMaximumHeight(150)
        details_layout.addWidget(self.details_box)
        ws_layout.addWidget(details_frame)
        splitter.addWidget(workspace)

        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumHeight(150)
        outer.addWidget(self.log_box)
        if not self.controller.show_logs:
            self.log_box.hide()
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 3)
        splitter.setSizes([390, 1110])

        self.status_label = QLabel("就绪")
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 4px 8px;")
        outer.addWidget(self.status_label)

    def _button(
        self, text: str, callback: Callable[[], Any], *, primary: bool = False, danger: bool = False
    ) -> QPushButton:
        button = QPushButton(text)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        if primary:
            button.setObjectName("primary")
        elif danger:
            button.setObjectName("danger")
        button.clicked.connect(callback)
        return button

    def _bind_shortcuts(self) -> None:
        def shortcut(keys: str, callback) -> None:
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(callback)

        shortcut("Ctrl+Q", self.close)
        shortcut("F1", self.show_help)
        shortcut("F5", self.run_plugin)
        shortcut("F6", self.cancel_plugin)
        shortcut("F2", self.export_results)
        shortcut("F4", self.copy_current_cell)
        shortcut("F7", self._focus_engine)
        shortcut("F8", self.toggle_download_symbols)
        shortcut("F9", self.open_symbol_dirs)
        shortcut("Ctrl+F", self._focus_result_filter)
        shortcut("Alt+Left", self.previous_page)
        shortcut("Alt+Right", self.next_page)
        shortcut("Ctrl+=", lambda: self._change_font(0.1))
        shortcut("Ctrl++", lambda: self._change_font(0.1))
        shortcut("Ctrl+-", lambda: self._change_font(-0.1))
        shortcut("Ctrl+0", lambda: self._change_font(reset=True))
        shortcut("Ctrl+C", self._on_ctrl_c)

    def keyPressEvent(self, event) -> None:
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            if event.key() in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
                self._change_font(0.1)
                return
            if event.key() == Qt.Key.Key_Minus:
                self._change_font(-0.1)
                return
            if event.key() == Qt.Key.Key_0:
                self._change_font(reset=True)
                return
        super().keyPressEvent(event)

    def _on_ctrl_c(self) -> None:
        widget = self._qapp.focusWidget()
        if isinstance(widget, (QLineEdit, QTextEdit, QPlainTextEdit)):
            widget.copy()
            return
        self.copy_current_cell()

    def _focus_engine(self) -> None:
        self.engine_combo.setFocus()

    def _focus_result_filter(self) -> None:
        if self.controller.results.table is not None:
            self.result_filter_edit.setFocus()
            self.result_filter_edit.selectAll()

    # -------------------------------------------------------------- startup
    def _startup(self) -> None:
        ctrl = self.controller
        self.title_label.setText(f"QT6 · {ctrl.engine_label()} · {ctrl.image_path.name}")
        self._log_startup_messages()
        ctrl.show_image_loading()
        self._refresh_all()
        self._begin_bootstrap()

    def _log_startup_messages(self) -> None:
        ctrl = self.controller
        ctrl.log("info", "vol3-tui (Qt 6 / PySide6) 启动")
        ctrl.log("info", f"引擎: {ctrl.engine_label()}")
        ctrl.log("info", f"镜像: {ctrl.image_path}")
        if ctrl.engine == ENGINE_VOL3:
            if ctrl.download_symbols:
                ctrl.log(
                    "warning",
                    "符号下载: 已显式允许（仅主要支持 Windows PDB；Linux/macOS ISF 仍需本地匹配文件）",
                )
            else:
                ctrl.log("info", "符号下载: 已禁用（离线模式）")
        elif ctrl.download_symbols:
            ctrl.log("info", "符号下载开关仅用于 Volatility 3；当前为 Volatility 2 引擎")
        for warning in ctrl.startup_warnings:
            ctrl.log("warning", warning)
        if ctrl._preset_warning:
            ctrl.log("warning", ctrl._preset_warning)

    def _begin_bootstrap(self) -> None:
        ctrl = self.controller
        self._bootstrap_generation += 1
        generation = self._bootstrap_generation
        engine = ctrl.engine
        ctrl.bootstrap_in_progress = True
        ctrl.bootstrap_ready = False
        self._refresh_all()

        def worker() -> None:
            ctrl.bootstrap(engine)

        self._bootstrap_thread = threading.Thread(target=worker, daemon=True)
        self._bootstrap_thread.start()
        QTimer.singleShot(120, lambda: self._poll_bootstrap(generation))

    def _poll_bootstrap(self, generation: int) -> None:
        if generation != self._bootstrap_generation:
            return
        if self._bootstrap_thread is not None and self._bootstrap_thread.is_alive():
            self._refresh_progress()
            QTimer.singleShot(120, lambda: self._poll_bootstrap(generation))
            return
        ctrl = self.controller
        if ctrl.bootstrap_ready and ctrl.current_plugin is None and ctrl.quick_plugins_shown:
            ctrl.select_plugin(ctrl.quick_plugins_shown[0])
        self._refresh_all()
        if (
            ctrl.engine == ENGINE_VOL2
            and ctrl.bootstrap_ready
            and not ctrl.current_vol2_profile()
            and ctrl.vol2_profiles
            and self._profile_prompted_generation != generation
        ):
            self._profile_prompted_generation = generation
            QTimer.singleShot(120, self.open_profile_picker)

    # --------------------------------------------------------------- engine
    def _on_engine_changed(self, _index: int) -> None:
        if self._syncing:
            return
        engine = self.engine_combo.currentData()
        ctrl = self.controller
        if engine not in (ENGINE_VOL3, ENGINE_VOL2) or engine == ctrl.engine:
            return
        if ctrl.bootstrap_in_progress or ctrl.job_running:
            ctrl.notify("插件正在运行或引擎仍在加载，暂时不能切换引擎。")
            self._sync_engine_combo()
            self._refresh_status()
            return
        if ctrl.current_table is not None:
            target_label = "Volatility 2" if engine == ENGINE_VOL2 else "Volatility 3"
            answer = QMessageBox.question(
                self,
                "切换引擎？",
                "切换引擎会清空当前结果和详情，并重新加载插件。\n\n"
                f"当前引擎: {ctrl.engine_label()}\n目标引擎: {target_label}",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                self._sync_engine_combo()
                return
        ctrl.switch_engine(engine)
        ctrl.show_image_loading()
        self._sync_engine_combo()
        self._refresh_all()
        self._begin_bootstrap()

    def _sync_engine_combo(self) -> None:
        self._syncing = True
        try:
            index = self.engine_combo.findData(self.controller.engine)
            if index >= 0:
                self.engine_combo.setCurrentIndex(index)
        finally:
            self._syncing = False

    def _on_profile_edited(self, text: str) -> None:
        if self._syncing:
            return
        self.controller.set_vol2_profile(text)
        self._refresh_image_info()
        self._render_quick_plugins(light=True)

    def _populate_profile_combo(self) -> None:
        ctrl = self.controller
        combo = self.vol2_profile_combo
        previous_syncing = self._syncing
        self._syncing = True
        try:
            current = ctrl.current_vol2_profile()
            combo.blockSignals(True)
            combo.clear()
            combo.addItems(list(ctrl.vol2_profiles))
            combo.setEditText(current)
            if ctrl.vol2_profiles:
                completer = QCompleter(list(ctrl.vol2_profiles), combo)
                completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
                completer.setFilterMode(Qt.MatchFlag.MatchContains)
                combo.setCompleter(completer)
            combo.blockSignals(False)
        finally:
            self._syncing = previous_syncing

    def open_profile_picker(self) -> None:
        ctrl = self.controller
        if ctrl.engine != ENGINE_VOL2 or ctrl.job_running or not ctrl.bootstrap_ready:
            return
        if not ctrl.vol2_profiles:
            ctrl.notify("当前 Vol2 没有返回内置 profile；可在左侧输入自定义名称。")
            self._refresh_status()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("选择 Vol2 Profile")
        dialog.resize(460, 520)
        layout = QVBoxLayout(dialog)
        filter_edit = QLineEdit()
        filter_edit.setPlaceholderText("过滤 profile")
        layout.addWidget(filter_edit)
        list_widget = QListWidget()
        layout.addWidget(list_widget, 1)

        def populate(query: str = "") -> None:
            list_widget.clear()
            needle = query.strip().lower()
            for profile in ctrl.vol2_profiles:
                if needle and needle not in profile.lower():
                    continue
                item = QListWidgetItem(profile)
                item.setData(Qt.ItemDataRole.UserRole, profile)
                list_widget.addItem(item)
            if list_widget.count():
                list_widget.setCurrentRow(0)

        def choose_current(_item=None) -> None:
            item = list_widget.currentItem()
            if item is None:
                return
            profile = item.data(Qt.ItemDataRole.UserRole)
            self.vol2_profile_combo.setEditText(profile)
            ctrl.set_vol2_profile(profile)
            ctrl.log("info", f"Vol2 Profile 已选择: {profile}")
            dialog.accept()
            self._refresh_all()

        filter_edit.textChanged.connect(populate)
        list_widget.itemDoubleClicked.connect(choose_current)
        list_widget.itemActivated.connect(choose_current)
        buttons = QDialogButtonBox()
        ok = buttons.addButton("选择", QDialogButtonBox.ButtonRole.AcceptRole)
        ok.setObjectName("primary")
        buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        ok.clicked.connect(choose_current)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        populate()
        dialog.exec()

    def open_vol2_advanced(self) -> None:
        ctrl = self.controller
        if ctrl.engine != ENGINE_VOL2 or ctrl.job_running or not ctrl.bootstrap_ready:
            return
        dialog = ParameterDialog(
            self, ctrl, None, ctrl.vol2_advanced_specs(),
            title="Volatility 2 全局选项（本次会话）",
            subtitle="仅影响本次会话后续的 Vol2 插件；留空/关闭表示不传。",
        )
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.result_values is not None:
            ctrl.apply_vol2_advanced(dialog.result_values)
            self._refresh_all()

    # ---------------------------------------------------------------- plugins
    def _on_plugin_filter(self, text: str) -> None:
        if self._syncing:
            return
        self.controller.set_plugin_filter(text)
        self._render_all_plugins()

    def _on_category(self, _index: int) -> None:
        if self._syncing:
            return
        value = self.category_combo.currentData() or "all"
        self.controller.set_category(value)
        self._render_all_plugins()

    def _select_plugin(self, plugin: PluginInfo) -> None:
        self.controller.select_plugin(plugin)
        self._refresh_current_plugin()
        self._refresh_plugin_highlight()
        self._refresh_controls()

    def _plugin_item_for(self, item: QListWidgetItem) -> PluginInfo | None:
        if item is None:
            return None
        return item.data(Qt.ItemDataRole.UserRole)

    def _on_quick_current_item(self, current: QListWidgetItem, _previous) -> None:
        if self._syncing_lists:
            return
        plugin = self._plugin_item_for(current)
        if plugin is not None and plugin is not self.controller.current_plugin:
            self._select_plugin(plugin)

    def _on_all_current_item(self, current: QListWidgetItem, _previous) -> None:
        if self._syncing_lists:
            return
        plugin = self._plugin_item_for(current)
        if plugin is not None and plugin is not self.controller.current_plugin:
            self._select_plugin(plugin)

    def _on_plugin_item_activated(self, item: QListWidgetItem) -> None:
        plugin = self._plugin_item_for(item)
        if plugin is None:
            return
        self._select_plugin(plugin)
        self.run_plugin()

    def _render_quick_plugins(self, *, light: bool = False) -> None:
        ctrl = self.controller
        self._quick_plugins = list(ctrl.quick_plugins_shown)
        labels = ctrl.quick_labels()
        self._syncing_lists = True
        try:
            self.quick_list.clear()
            for plugin, label in zip(self._quick_plugins, labels):
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, plugin)
                item.setToolTip(f"{plugin.shortcut}\n{plugin.description}")
                self.quick_list.addItem(item)
            self._sync_plugin_selection()
        finally:
            self._syncing_lists = False

    def _render_all_plugins(self) -> None:
        ctrl = self.controller
        self._all_plugins = list(ctrl.all_plugins_filtered)
        labels = ctrl.all_labels()
        self._syncing_lists = True
        try:
            self.all_list.clear()
            for plugin, label in zip(self._all_plugins, labels):
                item = QListWidgetItem(label)
                item.setData(Qt.ItemDataRole.UserRole, plugin)
                item.setToolTip(f"{plugin.shortcut}\n{plugin.category}\n{plugin.description}")
                self.all_list.addItem(item)
            total = len(ctrl.plugins)
            shown = len(self._all_plugins)
            if ctrl.plugin_filter or ctrl.category != "all":
                self.all_count_label.setText(f"匹配 {shown} / 共 {total} 个插件")
            else:
                self.all_count_label.setText(f"共 {total} 个插件")
            self._sync_plugin_selection()
        finally:
            self._syncing_lists = False

    def _sync_plugin_selection(self) -> None:
        current = self.controller.current_plugin
        if current is None:
            return
        for widget, plugins in (
            (self.quick_list, self._quick_plugins),
            (self.all_list, self._all_plugins),
        ):
            for index, plugin in enumerate(plugins):
                if plugin.key == current.key:
                    if widget.currentRow() != index:
                        widget.setCurrentRow(index)
                    widget.scrollToItem(widget.item(index))
                    break

    def _refresh_plugin_highlight(self) -> None:
        self._sync_plugin_selection()

    def _refresh_current_plugin(self) -> None:
        self.current_plugin_label.setText(self.controller.current_plugin_label())

    # ------------------------------------------------------------- parameters
    def run_plugin(self) -> None:
        ctrl = self.controller
        if ctrl.job_running:
            ctrl.notify("已有插件正在运行；请等待完成或按 F6 取消。")
            self._refresh_status()
            return
        if not ctrl.bootstrap_ready:
            ctrl.notify("插件仍在加载，请稍候。")
            self._refresh_status()
            return
        plugin = ctrl.current_plugin
        if plugin is None:
            ctrl.notify("请先在左侧选择一个插件。")
            self._refresh_status()
            return
        ctrl.select_plugin(plugin)
        self._refresh_current_plugin()
        if ctrl.engine == ENGINE_VOL2:
            if not ctrl.current_vol2_profile() and plugin.key not in {"imageinfo", "kdbgscan"}:
                ctrl.notify("Volatility 2 插件通常需要 Profile（例如 Win7SP1x64）；请先选择 Profile。")
                self._refresh_status()
                self.open_profile_picker()
                return
            self._form_request += 1
            token = self._form_request
            ctrl.notify(f"正在读取 {plugin.shortcut} 的 Volatility 2 参数…")
            self._refresh_status()

            def worker() -> None:
                try:
                    specs = ctrl.plugin_specs(plugin)
                except Exception as exc:
                    message = str(exc).strip() or f"{type(exc).__name__}: {exc}"
                    self._specs_queue.put(("failed", plugin, token, message))
                    return
                self._specs_queue.put(("ready", plugin, token, specs))

            self._specs_thread = threading.Thread(target=worker, daemon=True)
            self._specs_thread.start()
            if self._specs_timer is None:
                self._specs_timer = QTimer(self)
                self._specs_timer.setInterval(60)
                self._specs_timer.timeout.connect(self._poll_specs_queue)
            self._specs_timer.start()
            return
        try:
            specs = ctrl.plugin_specs(plugin)
        except Exception as exc:
            ctrl.log("error", f"读取 {plugin.shortcut} 参数失败: {exc}")
            ctrl.notify(f"无法读取 {plugin.shortcut} 的参数: {exc}")
            self._refresh_all()
            return
        self._open_plugin_form(plugin, specs)

    def _poll_specs_queue(self) -> None:
        ctrl = self.controller
        had_result = False
        try:
            while True:
                kind, plugin, token, payload = self._specs_queue.get_nowait()
                had_result = True
                if (
                    token != self._form_request or ctrl.engine != ENGINE_VOL2
                    or ctrl.current_plugin is not plugin
                ):
                    continue
                if kind == "ready":
                    if not ctrl.job_running:
                        self._open_plugin_form(plugin, payload)
                else:
                    ctrl.log("error", f"读取 {plugin.shortcut} 的 Vol2 参数失败: {payload}")
                    ctrl.notify(f"无法读取 {plugin.shortcut} 的参数: {payload}")
                    self._refresh_all()
        except queue.Empty:
            pass
        thread = self._specs_thread
        if had_result or (thread is not None and not thread.is_alive()):
            if self._specs_timer is not None:
                self._specs_timer.stop()
            self._specs_thread = None

    def _open_plugin_form(self, plugin: PluginInfo, specs: list) -> None:
        dialog = ParameterDialog(
            self, self.controller, plugin, specs,
            title=f"{plugin.shortcut} · 参数", subtitle=plugin.description,
        )
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.result_values is not None:
            self._start_plugin_job(plugin, dialog.result_values)

    # ------------------------------------------------------------- job run
    def _start_plugin_job(self, plugin: PluginInfo, params: dict[str, Any]) -> None:
        ctrl = self.controller
        job = ctrl.start_job(plugin, params)
        self._refresh_all()
        if job is None:
            return
        self._job_queue = queue.Queue()
        self._job_thread = threading.Thread(target=self._job_worker, args=(job, plugin), daemon=True)
        self._job_thread.start()
        self._job_poll_timer = QTimer(self)
        self._job_poll_timer.setInterval(60)
        self._job_poll_timer.timeout.connect(lambda: self._poll_job_queue(job, plugin))
        self._job_poll_timer.start()

    def _job_worker(self, job: PluginJob, plugin: PluginInfo) -> None:
        events = job.iter_events()
        try:
            for event in events:
                self._job_queue.put(("event", job, plugin, event))
        except Exception as exc:
            self._job_queue.put(("crash", job, plugin, exc))
        finally:
            try:
                events.close()
            except Exception:
                pass
            self._job_queue.put(("done", job, plugin, None))

    def _poll_job_queue(self, job: PluginJob, plugin: PluginInfo) -> None:
        ctrl = self.controller
        need_symbol_refresh = False
        done = False
        got_result = False
        try:
            while True:
                kind, _job, _plugin, payload = self._job_queue.get_nowait()
                if kind == "event":
                    if payload.kind == "result":
                        got_result = True
                    if ctrl.handle_event(job, plugin, payload):
                        need_symbol_refresh = True
                elif kind == "crash":
                    ctrl.handle_job_crash(job, payload)
                elif kind == "done":
                    ctrl.finish_job(job)
                    done = True
        except queue.Empty:
            pass
        if done:
            if self._job_poll_timer is not None:
                self._job_poll_timer.stop()
                self._job_poll_timer = None
            self._refresh_all()
            if need_symbol_refresh:
                self._request_symbol_refresh()
            if ctrl.current_table is not None and ctrl.results.displayed_rows:
                self._selected_col = 0
                self._select_row(0)
            return
        if got_result:
            self._render_results_table()
        self._refresh_progress()
        self._refresh_status()

    def cancel_plugin(self) -> None:
        if self.controller.cancel_job():
            self._refresh_all()

    # --------------------------------------------------------------- results
    def _render_results_table(self) -> None:
        ctrl = self.controller
        model = ctrl.results
        headers = model.headers()
        if headers != self._rendered_headers:
            self._rendered_headers = list(headers)
            self.table.clear()
            self.table.setColumnCount(len(headers))
            self.table.setHorizontalHeaderLabels(headers)
            for index, header in enumerate(headers):
                self.table.setColumnWidth(index, max(90, min(360, len(header) * 10 + 30)))
        self.table.setRowCount(0)
        self.table.setRowCount(len(model.displayed_rows))
        fm = self.table.fontMetrics()
        row_height = max(20, int(fm.height() + 8))
        for display_index in range(len(model.displayed_rows)):
            values = model.row_display_texts(display_index)
            self.table.setRowHeight(display_index, row_height)
            for column, text in enumerate(values):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                self.table.setItem(display_index, column, item)
        self.results_title.setText(model.title)
        self.result_count.setText(model.count_text())
        self.page_info.setText(model.page_info)
        multi = model.page_count > 1
        self.page_prev_button.setVisible(multi)
        self.page_info.setVisible(multi)
        self.page_next_button.setVisible(multi)
        self.page_prev_button.setEnabled(multi and model.page > 0)
        self.page_next_button.setEnabled(multi and model.page < model.page_count - 1)
        if model.displayed_rows:
            if self.table.currentRow() < 0:
                self.table.setCurrentCell(0, 0)
            self._refresh_details()

    def _on_result_filter(self, text: str) -> None:
        if self._syncing:
            return
        if self.controller.set_result_query(text):
            self._render_results_table()
            self._refresh_details()
            self._refresh_controls()

    def _on_header_clicked(self, column: int) -> None:
        self.controller.toggle_result_sort(column)
        self._render_results_table()
        self._refresh_details()
        if self.controller.results.displayed_rows:
            self._select_row(0)

    def previous_page(self) -> None:
        if self.controller.previous_page():
            self._render_results_table()
            self._refresh_details()
            self._select_row(0)
            self._refresh_controls()

    def next_page(self) -> None:
        if self.controller.next_page():
            self._render_results_table()
            self._refresh_details()
            self._select_row(0)
            self._refresh_controls()

    def _on_current_cell_changed(self, row: int, _col: int, _prev_row: int, _prev_col: int) -> None:
        if row >= 0:
            self.controller.highlight_row(row)
            self._refresh_details()

    def _on_cell_clicked(self, row: int, column: int) -> None:
        self._selected_col = column
        if row >= 0:
            self.controller.highlight_row(row)
            self._refresh_details()

    def _select_row(self, display_index: int) -> None:
        if 0 <= display_index < self.table.rowCount():
            self.table.selectRow(display_index)
            self.table.setCurrentCell(display_index, max(0, self._selected_col))
            self.table.scrollToItem(self.table.item(display_index, 0))

    def copy_current_cell(self) -> None:
        ctrl = self.controller
        if ctrl.job_running:
            ctrl.notify("插件正在运行；请等待完成或取消后再复制。")
            self._refresh_status()
            return
        if ctrl.current_table is None:
            ctrl.notify("没有可复制的结果；请先运行插件。")
            self._refresh_status()
            return
        row = self.table.currentRow()
        if row < 0:
            ctrl.notify("请先在结果表格中选择一个单元格。")
            self._refresh_status()
            return
        column = self.table.currentColumn()
        if column < 0:
            column = self._selected_col
        copied = ctrl.copy_cell(row, column)
        if copied is None:
            ctrl.notify("请先在结果表格中选择一个单元格。")
            self._refresh_status()
            return
        field, text = copied
        self._qapp.clipboard().setText(text)
        preview = text.replace("\n", " ⏎ ")
        if len(preview) > 60:
            preview = preview[:59] + "…"
        ctrl.notify(f"已复制 {field}" + (f": {preview}" if preview else "（空值）"))
        self._refresh_status()

    # --------------------------------------------------------------- export
    def export_results(self) -> None:
        ctrl = self.controller
        if ctrl.job_running or ctrl.export_running:
            ctrl.notify("插件或导出任务正在运行，请等待完成或取消。")
            self._refresh_status()
            return
        if ctrl.current_plugin is None or ctrl.current_table is None:
            ctrl.notify("没有可导出的结果；请先运行插件。")
            self._refresh_status()
            return
        self._open_export_dialog()

    def _open_export_dialog(self) -> None:
        ctrl = self.controller
        model = ctrl.results
        suggestions = ctrl.export_suggestions()
        dialog = QDialog(self)
        dialog.setWindowTitle("导出结果")
        dialog.resize(620, 400)
        layout = QVBoxLayout(dialog)
        summary = f"{ctrl.current_plugin.shortcut} · 共 {model.total_count} 行"
        if model.has_filter:
            summary += f" · 当前过滤 {model.filtered_count} 行"
        title = QLabel("导出结果")
        title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(title)
        layout.addWidget(QLabel(summary))
        grid = QGridLayout()
        grid.addWidget(QLabel("格式"), 0, 0)
        format_combo = QComboBox()
        format_combo.addItem("CSV（表格）", "csv")
        format_combo.addItem("JSON（带元数据）", "json")
        grid.addWidget(format_combo, 0, 1)
        grid.addWidget(QLabel("导出路径（可编辑）"), 1, 0)
        path_edit = QLineEdit(suggestions["csv"])
        grid.addWidget(path_edit, 1, 1)
        layout.addLayout(grid)
        filtered_check: QCheckBox | None = None
        if model.has_filter:
            filtered_check = QCheckBox(f"仅导出当前过滤结果（{model.filtered_count} 行）")
            filtered_check.setChecked(True)
            layout.addWidget(filtered_check)
        else:
            layout.addWidget(QLabel("当前没有过滤条件，将导出全部结果。"))
        note = QLabel(
            "路径由你确认后才会写入；已有文件需要再次点击“导出”才会覆盖。导出在后台写入，可取消。"
        )
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {MUTED};")
        layout.addWidget(note)
        message = QLabel("")
        message.setStyleSheet(f"color: {ERR};")
        message.setWordWrap(True)
        layout.addWidget(message)
        buttons = QDialogButtonBox()
        cancel_btn = buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        export_btn = buttons.addButton("导出", QDialogButtonBox.ButtonRole.AcceptRole)
        export_btn.setObjectName("primary")
        layout.addWidget(buttons)
        state = {"format": "csv", "overwrite_armed": False}

        def on_format(index: int) -> None:
            new_format = format_combo.itemData(index) or "csv"
            old = state["format"]
            state["format"] = new_format
            current = path_edit.text().strip()
            if current:
                path = Path(current).expanduser()
                if path.suffix.lower() in {f".{old}", ".csv", ".json"}:
                    path_edit.setText(str(path.with_suffix(f".{new_format}")))
            state["overwrite_armed"] = False
            message.setText("")

        format_combo.currentIndexChanged.connect(on_format)
        path_edit.textEdited.connect(lambda _t: (state.update(overwrite_armed=False), message.setText("")))
        result = {"request": None}

        def submit() -> None:
            raw_path = path_edit.text().strip()
            if not raw_path:
                message.setText("请填写导出路径。")
                return
            try:
                target = Path(raw_path).expanduser().absolute()
            except (OSError, ValueError) as exc:
                message.setText(f"导出路径无效: {exc}")
                return
            if target.exists():
                if target.is_dir():
                    message.setText("导出路径是一个目录，请输入文件名。")
                    return
                if not state["overwrite_armed"]:
                    state["overwrite_armed"] = True
                    message.setText(
                        f"文件已存在: {target}\n再次点击“导出”将覆盖该文件；修改路径会取消覆盖确认。"
                    )
                    return
            filtered_only = bool(filtered_check.isChecked()) if filtered_check is not None else False
            result["request"] = (state["format"], str(target), filtered_only, state["overwrite_armed"])
            dialog.accept()

        export_btn.clicked.connect(submit)
        cancel_btn.clicked.connect(dialog.reject)
        if dialog.exec() == QDialog.DialogCode.Accepted and result["request"] is not None:
            fmt, path, filtered_only, overwrite = result["request"]
            self._start_export(fmt, path, filtered_only, overwrite)

    def _start_export(self, fmt: str, path: str, filtered_only: bool, overwrite: bool) -> None:
        ctrl = self.controller
        ctrl.export_running = True
        cancel_event = threading.Event()
        progress_queue: queue.Queue = queue.Queue()
        self._refresh_controls()
        dialog = QDialog(self)
        dialog.setWindowTitle("导出中…")
        dialog.resize(480, 190)
        dialog.setModal(True)
        layout = QVBoxLayout(dialog)
        title = QLabel("正在后台导出…")
        title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(title)
        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(0)
        layout.addWidget(bar)
        label = QLabel("准备写入…")
        label.setStyleSheet(f"color: {MUTED};")
        layout.addWidget(label)

        def request_cancel() -> None:
            cancel_event.set()
            label.setText("正在取消…")

        cancel_btn = self._button("取消导出", request_cancel, danger=True)
        layout.addWidget(cancel_btn)

        def progress(done: int, total: int) -> None:
            progress_queue.put(("progress", done, total))

        def worker() -> None:
            outcome = ctrl.run_export(
                fmt=fmt, path=path, filtered_only=filtered_only, overwrite=overwrite,
                progress=progress, cancel_event=cancel_event,
            )
            progress_queue.put(("done", outcome, 0))

        def poll() -> None:
            try:
                while True:
                    item = progress_queue.get_nowait()
                    if item[0] == "progress":
                        _tag, done, total = item
                        bar.setValue(int(done * 100 / total) if total else 0)
                        label.setText(f"{done}/{total} 行")
                    elif item[0] == "done":
                        state["finished"] = True
                        dialog.accept()
                        return
            except queue.Empty:
                pass
            QTimer.singleShot(80, poll)

        state = {"finished": False}

        def on_finished(_result: int) -> None:
            if not state["finished"]:
                cancel_event.set()

        dialog.finished.connect(on_finished)
        self._export_thread = threading.Thread(target=worker, daemon=True)
        self._export_thread.start()
        QTimer.singleShot(80, poll)
        dialog.exec()
        state["finished"] = True
        self._refresh_all()

    # ----------------------------------------------------------- symbols etc.
    def toggle_download_symbols(self) -> None:
        ctrl = self.controller
        if ctrl.engine != ENGINE_VOL3:
            ctrl.notify("符号下载模式仅适用于 Volatility 3 引擎。")
            self._refresh_status()
            return
        if ctrl.job_running:
            ctrl.notify("插件正在运行；请等待完成或取消后再切换下载模式。")
            self._refresh_status()
            return
        target = not ctrl.download_symbols
        if target:
            text = (
                "本次会话将允许 Volatility 3 在需要时联网下载其支持的符号（目前主要是 Windows PDB）。\n\n"
                "• 不会写入配置；退出后恢复启动时的设置。\n"
                "• 只有运行需要符号且本地缺失的插件时才可能联网。\n"
                "• 建议先通过 --symbol-dirs 指定可写符号目录。\n"
                "• Linux/macOS 的 ISF 仍需匹配的本地文件。"
            )
            title = "启用符号下载？（仅本次会话）"
        else:
            text = "本次会话将恢复离线模式，不再允许 Volatility 3 自动下载符号。\n\n不会修改配置文件；退出后恢复启动时的设置。"
            title = "关闭符号下载？（仅本次会话）"
        answer = QMessageBox.question(
            self, title, text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        if ctrl.engine != ENGINE_VOL3 or ctrl.job_running or ctrl.download_symbols == target:
            return
        ctrl.toggle_download_symbols(target)
        self._refresh_all()

    def open_symbol_dirs(self) -> None:
        ctrl = self.controller
        if ctrl.engine != ENGINE_VOL3:
            ctrl.notify("符号目录和 ISF 扫描仅适用于 Volatility 3 引擎。")
            self._refresh_status()
            return
        if ctrl.job_running or not ctrl.bootstrap_ready:
            ctrl.notify("插件正在运行或仍在初始化，请稍候。")
            self._refresh_status()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("符号目录")
        dialog.resize(640, 500)
        layout = QVBoxLayout(dialog)
        title = QLabel("符号目录")
        title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(title)
        hint = QLabel(
            "每行一个额外的本地目录；空行和以 # 开头的注释会被忽略。\n"
            "这里编辑的是额外目录，Volatility 自带目录始终保留。只接受已经存在的目录。"
        )
        hint.setWordWrap(True)
        hint.setStyleSheet(f"color: {MUTED};")
        layout.addWidget(hint)
        box = QPlainTextEdit()
        box.setPlainText("\n".join(ctrl.config.symbol_dirs))
        layout.addWidget(box, 1)
        note = QLabel(
            "Windows ISF 放在 <目录>/windows/；Linux/macOS ISF 放在 <目录>/linux/ 或 <目录>/mac/。\n"
            "保存后立即更新本会话搜索路径并写入配置，不会触发联网。"
        )
        note.setWordWrap(True)
        note.setStyleSheet(f"color: {MUTED};")
        layout.addWidget(note)
        error = QLabel("")
        error.setStyleSheet(f"color: {ERR};")
        error.setWordWrap(True)
        layout.addWidget(error)
        buttons = QDialogButtonBox()
        cancel_btn = buttons.addButton("取消", QDialogButtonBox.ButtonRole.RejectRole)
        save_btn = buttons.addButton("保存", QDialogButtonBox.ButtonRole.AcceptRole)
        save_btn.setObjectName("primary")
        layout.addWidget(buttons)
        saved = {"dirs": None}

        def save() -> None:
            dirs, errors = ctrl.validate_symbol_dirs_text(box.toPlainText())
            if errors:
                error.setText("\n".join(errors[:6]))
                return
            saved["dirs"] = dirs
            dialog.accept()

        save_btn.clicked.connect(save)
        cancel_btn.clicked.connect(dialog.reject)
        if dialog.exec() == QDialog.DialogCode.Accepted and saved["dirs"] is not None:
            if ctrl.apply_symbol_dirs(saved["dirs"]):
                self._refresh_all()
                self._request_symbol_refresh()

    def _request_symbol_refresh(self) -> None:
        if self._symbol_thread is not None and self._symbol_thread.is_alive():
            return

        def worker() -> None:
            self.controller.refresh_symbols_status()

        self._symbol_thread = threading.Thread(target=worker, daemon=True)
        self._symbol_thread.start()

        def poll() -> None:
            if self._symbol_thread is not None and self._symbol_thread.is_alive():
                QTimer.singleShot(120, poll)
                return
            self._refresh_all()

        QTimer.singleShot(120, poll)

    def toggle_logs(self) -> None:
        shown = self.controller.toggle_logs()
        self.log_box.setVisible(shown)

    def show_help(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("vol3-tui 帮助")
        dialog.resize(720, 540)
        layout = QVBoxLayout(dialog)
        box = QPlainTextEdit()
        box.setReadOnly(True)
        box.setPlainText(HELP_TEXT + "\n\n字体缩放：Ctrl+= / Ctrl+- / Ctrl+0（或 GUI_FONT_SCALE 环境变量）")
        layout.addWidget(box, 1)
        buttons = QDialogButtonBox()
        buttons.addButton("关闭", QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.accepted.connect(dialog.accept)
        layout.addWidget(buttons)
        dialog.exec()

    # ---------------------------------------------------------------- render
    def _refresh_details(self) -> None:
        ctrl = self.controller
        self.details_title.setText(ctrl.details_title)
        self.details_box.setPlainText(ctrl.details_body)

    def _refresh_progress(self) -> None:
        ctrl = self.controller
        percent = max(0.0, min(100.0, ctrl.progress_percent))
        self.progress_bar.setValue(int(percent))
        self.progress_label.setText(ctrl.progress_message)

    def _refresh_controls(self) -> None:
        ctrl = self.controller
        busy = ctrl.bootstrap_in_progress or ctrl.job_running or ctrl.export_running
        self.run_button.setEnabled(
            ctrl.bootstrap_ready and not ctrl.job_running and not ctrl.export_running and ctrl.current_plugin is not None
        )
        self.cancel_button.setEnabled(
            ctrl.job_running and ctrl.current_job is not None and not ctrl.current_job.cancel_requested
        )
        self.export_button.setEnabled(not ctrl.job_running and not ctrl.export_running and ctrl.current_table is not None)
        self.plugin_filter_edit.setEnabled(ctrl.bootstrap_ready)
        self.category_combo.setEnabled(ctrl.bootstrap_ready)
        self.quick_list.setEnabled(ctrl.bootstrap_ready)
        self.all_list.setEnabled(ctrl.bootstrap_ready)
        self.engine_combo.setEnabled(not busy)
        is_vol2 = ctrl.engine == ENGINE_VOL2
        vol2_ready = is_vol2 and ctrl.bootstrap_ready and not busy
        self.vol2_profile_combo.setEnabled(is_vol2 and not busy)
        self.profile_pick_button.setEnabled(vol2_ready)
        self.vol2_advanced_button.setEnabled(vol2_ready)
        self.vol2_hint.setVisible(is_vol2 and ctrl.bootstrap_ready and not ctrl.current_vol2_profile())
        self.download_button.setEnabled(ctrl.engine == ENGINE_VOL3 and not busy)
        self.symbols_button.setEnabled(ctrl.engine == ENGINE_VOL3 and not busy and ctrl.bootstrap_ready)
        self.result_filter_edit.setEnabled(ctrl.current_table is not None)
        self.copy_cell_button.setEnabled(ctrl.current_table is not None)
        self.vol2_bar.setVisible(is_vol2)
        self._refresh_image_info()

    def _refresh_image_info(self) -> None:
        ctrl = self.controller
        color = TEXT
        if ctrl.image_loading:
            color = MUTED
        elif ctrl.image_info_error:
            color = ERR
        self.image_info_label.setStyleSheet(
            f"background: {CARD}; border-radius: 6px; padding: 6px; color: {color};"
        )
        self.image_info_label.setText(ctrl.image_info_text)

    def _refresh_status(self) -> None:
        ctrl = self.controller
        self.status_label.setText(ctrl.feedback)
        self.progress_label.setText(ctrl.progress_message)
        self._refresh_progress()
        self.log_box.setPlainText(ctrl.log_text())

    def _refresh_all(self) -> None:
        ctrl = self.controller
        self.title_label.setText(f"QT6 · {ctrl.engine_label()} · {ctrl.image_path.name}")
        self._sync_engine_combo()
        self._syncing = True
        try:
            self._populate_profile_combo()
            categories = ctrl.category_options()
            self.category_combo.clear()
            for category in categories:
                self.category_combo.addItem("全部分类" if category == "all" else category, category)
            index = self.category_combo.findData(ctrl.category)
            if index < 0:
                ctrl.category = "all"
                index = 0
            self.category_combo.setCurrentIndex(index)
            if self.plugin_filter_edit.text() != ctrl.plugin_filter:
                self.plugin_filter_edit.setText(ctrl.plugin_filter)
        finally:
            self._syncing = False
        self._refresh_image_info()
        self._render_quick_plugins()
        self._render_all_plugins()
        self._refresh_current_plugin()
        self._render_results_table()
        if ctrl.engine == ENGINE_VOL2 and ctrl.bootstrap_ready and not ctrl.current_vol2_profile():
            self.vol2_hint.show()
        else:
            self.vol2_hint.hide()
        self._refresh_details()
        self._refresh_progress()
        self._refresh_controls()
        self._refresh_status()

    def closeEvent(self, event) -> None:
        ctrl = self.controller
        if ctrl.current_job is not None:
            try:
                ctrl.current_job.cancel()
            except Exception:
                pass
        ctrl.cancel_export()
        if self._job_poll_timer is not None:
            self._job_poll_timer.stop()
        thread = self._export_thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        ctrl.save_config(silent=True)
        super().closeEvent(event)

    # ------------------------------------------------------------ compatibility
    def run(self) -> None:
        """Entry used by the CLI: show the window and run the Qt event loop."""
        self.show()
        self._qapp.exec()


# Backwards-friendly alias so existing CLI code and tests keep working.
Vol3TuiApp = Vol3GuiApp
