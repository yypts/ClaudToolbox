"""Qt 6 main window for ClaudToolbox."""

from __future__ import annotations

import os
from pathlib import Path

from .qt_support import (
    ACCENT,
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
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QScrollArea,
    Qt,
    QTimer,
    QVBoxLayout,
    QWidget,
    ensure_qapp,
    fit_window,
    make_button,
)

from PySide6.QtCore import QProcess, QProcessEnvironment, QUrl
from PySide6.QtGui import QDesktopServices, QIcon, QPixmap
from PySide6.QtWidgets import QFileDialog, QGridLayout, QSizePolicy

from . import __app_name__, __version__
from .catalog import CATEGORY_ORDER, TOOLS, ToolSpec
from .runner import build_command, tool_directory

EXTRA_QSS = f"""
QFrame#hero {{
    background: {PANEL};
    border: 1px solid {BORDER};
    border-radius: 14px;
}}
QFrame#toolCard {{
    background: {CARD};
    border: 1px solid {BORDER};
    border-radius: 12px;
}}
QFrame#toolCard:hover {{
    border-color: #3b82f6;
    background: #141f33;
}}
QLabel#heroTitle {{
    font-size: 20pt;
    font-weight: bold;
    color: {TEXT};
}}
QLabel#heroSubtitle {{
    color: {MUTED};
}}
QLabel#cardTitle {{
    font-size: 12.5pt;
    font-weight: bold;
    color: {TEXT};
}}
QLabel#cardDesc {{
    color: #cbd5e1;
}}
QLabel#cardStatus {{
    color: {MUTED};
}}
QLabel#cardPath {{
    color: #64748b;
    font-family: "DejaVu Sans Mono", monospace;
    font-size: 8.5pt;
}}
QPushButton#cardLaunch {{
    background: #1d4ed8;
    border: 1px solid #3b82f6;
    font-weight: bold;
    padding: 6px 14px;
}}
QPushButton#cardLaunch:hover {{
    background: #2563eb;
}}
QPushButton#cardStop {{
    padding: 6px 10px;
}}
"""


def _tint(color: str, alpha: float) -> str:
    value = color.lstrip("#")
    if len(value) != 6:
        return f"rgba(56, 189, 248, {alpha})"
    r = int(value[0:2], 16)
    g = int(value[2:4], 16)
    b = int(value[4:6], 16)
    return f"rgba({r}, {g}, {b}, {alpha})"


class ToolCard(QFrame):
    def __init__(self, spec: ToolSpec, on_launch, on_stop) -> None:
        super().__init__()
        self.spec = spec
        self._on_launch = on_launch
        self._on_stop = on_stop
        self.setObjectName("toolCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumWidth(330)
        self.setToolTip(f"{spec.name} — {spec.description}\n目录：{tool_directory(spec)}")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(9)

        top = QHBoxLayout()
        top.setSpacing(8)
        badge = QLabel(spec.category)
        badge.setStyleSheet(
            "QLabel {"
            f"background: {_tint(spec.accent, 0.16)};"
            f"color: {spec.accent};"
            f"border: 1px solid {_tint(spec.accent, 0.45)};"
            "border-radius: 8px; padding: 2px 8px; font-size: 8.5pt; font-weight: bold;"
            "}"
        )
        badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        title = QLabel(spec.name)
        title.setObjectName("cardTitle")
        top.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)
        top.addWidget(title, 1, Qt.AlignmentFlag.AlignVCenter)
        layout.addLayout(top)

        desc = QLabel(spec.description)
        desc.setObjectName("cardDesc")
        desc.setWordWrap(True)
        desc.setMinimumHeight(42)
        layout.addWidget(desc)

        self.path_label = QLabel(f"tools/{spec.directory}")
        self.path_label.setObjectName("cardPath")
        layout.addWidget(self.path_label)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.status_label = QLabel("就绪")
        self.status_label.setObjectName("cardStatus")
        footer.addWidget(self.status_label, 1)
        self.stop_button = make_button("停止", self._handle_stop)
        self.stop_button.setObjectName("cardStop")
        self.stop_button.setEnabled(False)
        footer.addWidget(self.stop_button)
        self.launch_button = make_button(self._launch_label(), self._handle_launch, primary=True)
        self.launch_button.setObjectName("cardLaunch")
        footer.addWidget(self.launch_button)
        layout.addLayout(footer)

    def _launch_label(self) -> str:
        if self.spec.needs_file == "image":
            return "选择镜像并启动"
        if self.spec.needs_file == "binary":
            return "选择二进制并启动"
        return "启动"

    def _handle_launch(self) -> None:
        self._on_launch(self.spec)

    def _handle_stop(self) -> None:
        self._on_stop(self.spec)

    def set_status(self, text: str, color: str = MUTED) -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"color: {color};")

    def set_running(self, running: bool) -> None:
        self.launch_button.setEnabled(not running)
        self.stop_button.setEnabled(running)
        self.launch_button.setText("运行中" if running else self._launch_label())


class MainWindow(QMainWindow):
    def __init__(self, icon_path: str | None = None) -> None:
        super().__init__()
        self.setWindowTitle(f"{__app_name__} — 安全测试工具箱")
        self._icon_path = icon_path
        self._processes: dict[str, QProcess] = {}
        self._cards: dict[str, ToolCard] = {}
        self._all_cards: list[ToolCard] = []
        self._filter_text = ""

        if icon_path:
            self.setWindowIcon(QIcon(icon_path))

        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(18, 16, 18, 12)
        root_layout.setSpacing(12)
        root_layout.addWidget(self._build_hero())

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.grid_host = QWidget()
        self.grid = QGridLayout(self.grid_host)
        self.grid.setContentsMargins(2, 2, 8, 8)
        self.grid.setHorizontalSpacing(14)
        self.grid.setVerticalSpacing(14)
        self.grid.setColumnStretch(0, 1)
        self.grid.setColumnStretch(1, 1)
        self.scroll.setWidget(self.grid_host)
        root_layout.addWidget(self.scroll, 1)

        for spec in TOOLS:
            card = ToolCard(spec, self.launch_tool, self.stop_tool)
            self._cards[spec.id] = card
            self._all_cards.append(card)
        self._rebuild_grid()

        self.statusBar().showMessage("就绪 — 选择工具卡片启动对应桌面应用")
        self.font_scale = FontScale(QApplication.instance(), self, accent=ACCENT, extra=EXTRA_QSS)
        fit_window(self, 1120, 800)
        self.setMinimumSize(820, 560)

    def _build_hero(self) -> QWidget:
        hero = QFrame()
        hero.setObjectName("hero")
        layout = QHBoxLayout(hero)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(14)

        icon_label = QLabel()
        icon_label.setFixedSize(68, 68)
        if self._icon_path:
            pixmap = QPixmap(self._icon_path)
            if not pixmap.isNull():
                icon_label.setPixmap(
                    pixmap.scaled(
                        68,
                        68,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                )
        layout.addWidget(icon_label, 0, Qt.AlignmentFlag.AlignVCenter)

        text_col = QVBoxLayout()
        text_col.setSpacing(2)
        title = QLabel(__app_name__)
        title.setObjectName("heroTitle")
        subtitle = QLabel(f"离线安全测试工具箱 · Qt 6 / PySide6 · {len(TOOLS)} 个工具 · v{__version__}")
        subtitle.setObjectName("heroSubtitle")
        hint = QLabel("字体缩放：Ctrl+= / Ctrl+- / Ctrl+0　·　每个工具在独立进程中运行")
        hint.setStyleSheet(f"color: #64748b;")
        text_col.addWidget(title)
        text_col.addWidget(subtitle)
        text_col.addWidget(hint)
        layout.addLayout(text_col, 1)

        right_col = QVBoxLayout()
        right_col.setSpacing(8)
        self.search = QLineEdit()
        self.search.setPlaceholderText("搜索工具（名称 / 分类 / 关键字）")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(250)
        self.search.textChanged.connect(self._on_search_changed)
        right_col.addWidget(self.search)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addStretch(1)
        open_tools = make_button("打开工具目录", self._open_tools_dir)
        actions.addWidget(open_tools)
        stop_all = make_button("停止全部", self.stop_all, danger=True)
        actions.addWidget(stop_all)
        right_col.addLayout(actions)
        layout.addLayout(right_col, 0)
        return hero

    def _open_tools_dir(self) -> None:
        from .catalog import tools_root

        QDesktopServices.openUrl(QUrl.fromLocalFile(str(tools_root())))

    def _on_search_changed(self, text: str) -> None:
        self._filter_text = text.strip().lower()
        self._rebuild_grid()

    def _matches(self, card: ToolCard) -> bool:
        if not self._filter_text:
            return True
        spec = card.spec
        haystack = f"{spec.id} {spec.name} {spec.category} {spec.description} {spec.directory}".lower()
        return all(part in haystack for part in self._filter_text.split())

    def _rebuild_grid(self) -> None:
        while self.grid.count():
            item = self.grid.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)
        visible = [card for card in self._all_cards if self._matches(card)]
        order = {cat: idx for idx, cat in enumerate(CATEGORY_ORDER)}
        visible.sort(key=lambda c: (order.get(c.spec.category, 99), TOOLS.index(c.spec)))
        for idx, card in enumerate(visible):
            card.setParent(self.grid_host)
            card.show()
            self.grid.addWidget(card, idx // 2, idx % 2)
        if not visible:
            empty = QLabel("没有匹配的工具，试试其他关键字。")
            empty.setStyleSheet(f"color: {MUTED}; padding: 24px;")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.grid.addWidget(empty, 0, 0, 1, 2)
        self._update_status_bar()

    def _update_status_bar(self) -> None:
        running = len(self._processes)
        if running:
            names = []
            for spec in TOOLS:
                if spec.id in self._processes:
                    names.append(spec.name)
            self.statusBar().showMessage(f"运行中 {running} 个工具：{'、'.join(names)}")
        else:
            self.statusBar().showMessage(f"就绪 — {len(TOOLS)} 个工具可选，点击卡片上的启动按钮打开对应 GUI")

    def _set_card_running(self, spec: ToolSpec, running: bool) -> None:
        card = self._cards.get(spec.id)
        if card is not None:
            card.set_running(running)

    def launch_tool(self, spec: ToolSpec) -> None:
        existing = self._processes.get(spec.id)
        if existing is not None and existing.state() != QProcess.ProcessState.NotRunning:
            QMessageBox.information(self, __app_name__, f"{spec.name} 已经在运行中。")
            return

        extra_args: list[str] = []
        if spec.needs_file:
            start_dir = os.environ.get("CLAUD_TOOLBOX_REAL_HOME") or str(Path.home())
            path, _selected = QFileDialog.getOpenFileName(
                self,
                spec.file_caption or "选择文件",
                start_dir,
                spec.file_filter,
            )
            if not path:
                return
            extra_args = [path]

        try:
            argv, cwd, env_dict = build_command(spec, extra_args or None)
        except FileNotFoundError as exc:
            QMessageBox.warning(self, __app_name__, str(exc))
            return

        proc = QProcess(self)
        proc.setProgram(argv[0])
        proc.setArguments(argv[1:])
        proc.setWorkingDirectory(str(cwd))
        proc_env = QProcessEnvironment()
        for key, value in env_dict.items():
            proc_env.insert(key, value)
        proc.setProcessEnvironment(proc_env)
        proc.setProcessChannelMode(QProcess.ProcessChannelMode.ForwardedChannels)

        card = self._cards.get(spec.id)
        self._processes[spec.id] = proc
        self._set_card_running(spec, True)
        if card is not None:
            card.set_status("启动中…", WARN)
        self._update_status_bar()

        def on_started(spec=spec, proc=proc) -> None:
            card = self._cards.get(spec.id)
            if card is not None:
                card.set_status(f"运行中 · PID {proc.processId()}", OK)
            self._update_status_bar()

        def on_error(error, spec=spec, proc=proc) -> None:
            if error == QProcess.ProcessError.FailedToStart:
                self._processes.pop(spec.id, None)
                self._set_card_running(spec, False)
                card = self._cards.get(spec.id)
                if card is not None:
                    card.set_status("启动失败", ERR)
                QMessageBox.warning(
                    self,
                    __app_name__,
                    f"{spec.name} 启动失败：{proc.errorString()}\n命令：{' '.join(proc.program() and [proc.program(), *proc.arguments()])}",
                )
                self._update_status_bar()

        def on_finished(code, _status, spec=spec) -> None:
            self._processes.pop(spec.id, None)
            self._set_card_running(spec, False)
            card = self._cards.get(spec.id)
            if card is not None:
                if code == 0:
                    card.set_status("已退出", MUTED)
                else:
                    card.set_status(f"已退出（代码 {code}）", WARN)
            self._update_status_bar()

        proc.started.connect(on_started)
        proc.errorOccurred.connect(on_error)
        proc.finished.connect(on_finished)
        proc.start()

    def stop_tool(self, spec: ToolSpec) -> None:
        proc = self._processes.get(spec.id)
        if proc is None:
            return
        card = self._cards.get(spec.id)
        if card is not None:
            card.set_status("正在停止…", WARN)
        proc.terminate()

        def force_kill(spec_id=spec.id, proc=proc) -> None:
            current = self._processes.get(spec_id)
            if current is proc and proc.state() != QProcess.ProcessState.NotRunning:
                proc.kill()

        QTimer.singleShot(2500, force_kill)

    def stop_all(self) -> None:
        for spec in TOOLS:
            if spec.id in self._processes:
                self.stop_tool(spec)

    def closeEvent(self, event) -> None:  # noqa: N802
        for proc in list(self._processes.values()):
            if proc.state() != QProcess.ProcessState.NotRunning:
                proc.terminate()
        for proc in list(self._processes.values()):
            if proc.state() != QProcess.ProcessState.NotRunning:
                if not proc.waitForFinished(400):
                    proc.kill()
                    proc.waitForFinished(200)
        self._processes.clear()
        event.accept()


def run_launcher(icon_path: str | None = None) -> int:
    app = ensure_qapp("ClaudToolbox")
    if icon_path:
        app.setWindowIcon(QIcon(icon_path))
    window = MainWindow(icon_path)
    window.show()
    return app.exec()
