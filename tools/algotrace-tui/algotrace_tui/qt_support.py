"""Shared PySide6 (Qt 6) helpers: glib preload, theme, font zoom, window fit."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path


def _find_qtlibs() -> Path | None:
    here = Path(__file__).resolve()
    for parent in (here.parent, *here.parent.parents):
        candidate = parent / "_qtlibs"
        if candidate.is_dir():
            return candidate
        candidate = parent / "src" / "vol3_tui" / "_qtlibs"
        if candidate.is_dir():
            return candidate
        candidate = parent / "vol3-tui" / "src" / "vol3_tui" / "_qtlibs"
        if candidate.is_dir():
            return candidate
        candidate = here.parent / "_qtlibs"
        if candidate.is_dir():
            return candidate
    return None


def _preload_qt_glib() -> None:
    libs = _find_qtlibs()
    mode = getattr(ctypes, "RTLD_GLOBAL", 0)
    for name in ("libpcre2-8.so.0", "libglib-2.0.so.0", "libgthread-2.0.so.0"):
        try:
            ctypes.CDLL(name, mode=mode)
            continue
        except OSError:
            pass
        if libs is None:
            continue
        path = libs / name
        if not path.is_file():
            continue
        try:
            ctypes.CDLL(str(path), mode=mode)
        except OSError:
            pass


_preload_qt_glib()

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QGuiApplication, QKeySequence, QPalette, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFrame,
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

BG = "#0b1220"
PANEL = "#0f172a"
CARD = "#111827"
BORDER = "#22304a"
TEXT = "#e2e8f0"
MUTED = "#94a3b8"
ACCENT = "#7dd3fc"
OK = "#4ade80"
WARN = "#fbbf24"
ERR = "#f87171"

FONT_SCALE_ENV = ("GUI_FONT_SCALE", "TUI_FONT_SCALE", "CTK_FONT_SCALE")
BASE_FONT_PT = 10.0


def parse_scale(raw: str | None, minimum: float, maximum: float) -> float | None:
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


def _apply_dark_palette(app: QApplication) -> None:
    """Force a dark palette regardless of the desktop light/dark theme.

    Widgets that are not covered by explicit QSS rules (scroll-area viewports,
    popup menus, item views, tooltips, disabled text) otherwise inherit the
    system light palette and render light-on-light or dark-on-dark.
    """
    palette = app.palette()
    colors = (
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
        (QPalette.ColorRole.Mid, BORDER),
        (QPalette.ColorRole.Midlight, PANEL),
        (QPalette.ColorRole.Shadow, "#020617"),
    )
    for role, color in colors:
        palette.setColor(role, QColor(color))
    for role in (
        QPalette.ColorRole.Text,
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.ButtonText,
        QPalette.ColorRole.PlaceholderText,
    ):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor("#64748b"))
    app.setPalette(palette)


def ensure_qapp(app_name: str = "tool") -> QApplication:
    app = QApplication.instance()
    if app is not None:
        return app
    scale = parse_scale(os.environ.get("GUI_SCALE"), 0.5, 4.0)
    if scale is not None and "QT_SCALE_FACTOR" not in os.environ:
        os.environ["QT_SCALE_FACTOR"] = f"{scale:g}"
    try:
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
    except Exception:
        pass
    app = QApplication([app_name])
    app.setStyle("Fusion")
    _apply_dark_palette(app)
    return app


def stylesheet(font_pt: float, accent: str = ACCENT, extra: str = "") -> str:
    return f"""
    QMainWindow, QDialog {{ background: {BG}; }}
    QWidget {{ color: {TEXT}; font-size: {font_pt:.1f}pt; background: transparent; }}
    QToolTip {{ background: {CARD}; color: {TEXT}; border: 1px solid #334155; padding: 4px; }}
    QMenuBar, QMenu, QStatusBar {{ background: {PANEL}; color: {TEXT}; }}
    QStatusBar::item {{ border: none; }}
    QMenu::item:selected {{ background: #1d4ed8; color: #ffffff; }}
    QMenu::separator {{ height: 1px; background: {BORDER}; margin: 4px 8px; }}
    QFrame#panel {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 8px; }}
    QFrame#detailsPanel {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 6px; }}
    QGroupBox {{ border: 1px solid #2b3b57; border-radius: 6px; margin-top: 12px; padding-top: 10px; }}
    QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 6px; color: {accent}; font-weight: bold; }}
    QPushButton {{ background: {CARD}; border: 1px solid #2b3b57; border-radius: 5px; padding: 5px 10px; text-align: center; }}
    QPushButton:hover {{ background: #1e293b; border-color: #3b82f6; }}
    QPushButton:pressed {{ background: #172554; }}
    QPushButton:focus {{ border: 1px solid {accent}; }}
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
        border-color: {accent};
    }}
    QPlainTextEdit, QTextEdit {{ font-family: "DejaVu Sans Mono", monospace; }}
    QListWidget {{ outline: none; }}
    QListWidget::item {{ padding: 5px 7px; border-radius: 4px; margin: 1px 0; }}
    QListWidget::item:hover {{ background: #1e293b; }}
    QListWidget::item:selected {{ background: #1d4ed8; color: #ffffff; border: 1px solid #60a5fa; }}
    QTableWidget {{ gridline-color: #1e293b; alternate-background-color: #0f172a; outline: none; }}
    QTableWidget::item {{ padding: 3px 6px; }}
    QTableWidget::item:selected {{ background: #1d4ed8; color: #ffffff; }}
    QHeaderView::section {{ background: {CARD}; color: {accent}; border: 1px solid {BORDER}; padding: 5px; font-weight: bold; }}
    QTabWidget::pane {{ border: 1px solid {BORDER}; border-radius: 6px; top: -1px; background: {PANEL}; }}
    QTabBar::tab {{ background: {CARD}; padding: 5px 14px; border: 1px solid {BORDER}; border-bottom: none; border-top-left-radius: 5px; border-top-right-radius: 5px; }}
    QTabBar::tab:selected {{ background: #1d4ed8; color: #ffffff; }}
    QTabBar::tab:hover {{ background: #1e293b; }}
    QProgressBar {{ background: {CARD}; border: 1px solid #2b3b57; border-radius: 5px; text-align: center; height: 18px; }}
    QProgressBar::chunk {{ background: #2563eb; border-radius: 4px; }}
    QScrollArea {{ border: none; background: transparent; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}
    QAbstractScrollArea::corner {{ background: {PANEL}; }}
    QTableCornerButton::section {{ background: {CARD}; border: 1px solid {BORDER}; }}
    QScrollBar:vertical {{ background: {PANEL}; width: 10px; margin: 0; }}
    QScrollBar::handle:vertical {{ background: #334155; border-radius: 5px; min-height: 24px; }}
    QScrollBar::handle:vertical:hover {{ background: #475569; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; }}
    QCheckBox::indicator {{ width: 16px; height: 16px; }}
    {extra}
    """


class FontScale:
    """Global font-size zoom for a Qt window (Ctrl+= / Ctrl+- / Ctrl+0)."""

    def __init__(self, app: QApplication, window: QMainWindow, *, accent: str = ACCENT, extra: str = "") -> None:
        self.app = app
        self.window = window
        self.accent = accent
        self.extra = extra
        env_value = next((os.environ.get(name) for name in FONT_SCALE_ENV if os.environ.get(name)), None)
        self.scale = parse_scale(env_value, 0.6, 3.0) or 1.0
        self._install_shortcuts()
        self.apply()

    def _install_shortcuts(self) -> None:
        def shortcut(keys: str, callback) -> None:
            sc = QShortcut(QKeySequence(keys), self.window)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(callback)

        shortcut("Ctrl+=", lambda: self.change(0.1))
        shortcut("Ctrl++", lambda: self.change(0.1))
        shortcut("Ctrl+-", lambda: self.change(-0.1))
        shortcut("Ctrl+0", self.reset)

    def apply(self) -> None:
        self.app.setStyleSheet(stylesheet(BASE_FONT_PT * self.scale, self.accent, self.extra))
        callback = getattr(self.window, "on_font_scale_changed", None)
        if callable(callback):
            try:
                callback()
            except Exception:
                pass

    def change(self, delta: float) -> None:
        self.scale = round(max(0.6, min(3.0, self.scale + delta)) * 10) / 10
        self.apply()

    def reset(self) -> None:
        self.scale = 1.0
        self.apply()


def fit_window(window: QMainWindow, width: int, height: int) -> None:
    try:
        screen = QGuiApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            width = min(width, int(avail.width() * 0.96))
            height = min(height, int(avail.height() * 0.94))
    except Exception:
        pass
    window.resize(max(640, width), max(480, height))


def make_button(text: str, callback, *, primary: bool = False, danger: bool = False) -> QPushButton:
    button = QPushButton(text)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    if primary:
        button.setObjectName("primary")
    elif danger:
        button.setObjectName("danger")
    button.clicked.connect(callback)
    return button


def clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.deleteLater()
        else:
            child = item.layout()
            if child is not None:
                clear_layout(child)


def read_only_text(parent_layout) -> QPlainTextEdit:
    box = QPlainTextEdit()
    box.setReadOnly(True)
    parent_layout.addWidget(box)
    return box


def list_to_plain(box: QPlainTextEdit, text: str) -> None:
    box.setPlainText(text)
