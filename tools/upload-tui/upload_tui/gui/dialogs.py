"""Qt 6 export dialog for upload-tui (explicit path confirmation)."""
from __future__ import annotations

from .qt_support import QCheckBox, QComboBox, QDialog, QHBoxLayout, QLabel, QLineEdit, QPlainTextEdit, QVBoxLayout

from ..core.export import (
    DEFAULT_EXPORT_NAME, EXPORT_FORMAT_LABELS, EXPORT_FORMAT_ORDER,
    export_path_hint, prepare_export_dialog, resolve_export_path, write_export_text,
)
from .qt_support import ACCENT, ERR, MUTED, make_button


class ExportDialog(QDialog):
    """Modal dialog that previews and exports one selected text payload."""

    def __init__(self, master, contents: dict[str, str], *, default_format: str = "preview",
                 default_filename: str = DEFAULT_EXPORT_NAME, on_result=None) -> None:
        super().__init__(master)
        self._on_result = on_result
        self.contents, self.format_order, self.default_format, self.default_filename = prepare_export_dialog(
            contents, default_format=default_format, default_filename=default_filename
        )
        self.setWindowTitle("导出为文本文件"); self.resize(860, 700)
        layout = QVBoxLayout(self)
        title = QLabel("导出为文本文件"); title.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        layout.addWidget(title)
        hint = QLabel("仅在点击“确认导出”后写入一次；父目录不存在时会自动创建。导出不会打开、上传或执行文件内容。")
        hint.setWordWrap(True); hint.setStyleSheet(f"color: {MUTED};"); layout.addWidget(hint)
        layout.addWidget(QLabel("目标路径（绝对路径，或相对当前目录）"))
        self.path_entry = QLineEdit(self.default_filename); layout.addWidget(self.path_entry)
        self.path_hint = QLabel(""); self.path_hint.setStyleSheet(f"color: {MUTED};"); layout.addWidget(self.path_hint)
        layout.addWidget(QLabel("导出内容"))
        self.format_menu = QComboBox()
        for fmt in self.format_order:
            self.format_menu.addItem(EXPORT_FORMAT_LABELS.get(fmt, fmt), fmt)
        idx = self.format_menu.findData(self.default_format)
        if idx >= 0: self.format_menu.setCurrentIndex(idx)
        layout.addWidget(self.format_menu)
        self.overwrite_checkbox = QCheckBox("允许覆盖已有文件"); layout.addWidget(self.overwrite_checkbox)
        self.preview = QPlainTextEdit(); self.preview.setReadOnly(True); layout.addWidget(self.preview, 1)
        self.error_label = QLabel(""); self.error_label.setStyleSheet(f"color: {ERR};"); self.error_label.setWordWrap(True)
        layout.addWidget(self.error_label)
        row = QHBoxLayout(); row.addStretch(1)
        row.addWidget(make_button("取消", self._cancel))
        row.addWidget(make_button("确认导出", self.confirm, primary=True))
        layout.addLayout(row)
        self.path_entry.textChanged.connect(self._refresh_path_hint)
        self.format_menu.currentIndexChanged.connect(self._refresh_preview)
        self._refresh_path_hint(); self._refresh_preview()

    def _refresh_path_hint(self) -> None:
        self.path_hint.setText(export_path_hint(self.path_entry.text(), self.default_filename))
        self.error_label.setText("")

    def current_format(self) -> str:
        value = self.format_menu.currentData()
        return value if value in self.contents else self.default_format

    def _refresh_preview(self) -> None:
        self.preview.setPlainText(self.contents[self.current_format()])
        self.error_label.setText("")

    def _cancel(self) -> None:
        self.reject()
        if callable(self._on_result):
            self._on_result(None)

    def confirm(self) -> None:
        path_text = self.path_entry.text()
        if not path_text.strip():
            self.error_label.setText("请填写导出路径。"); return
        text = self.contents[self.current_format()]
        try:
            written = write_export_text(path_text, text, allow_overwrite=bool(self.overwrite_checkbox.isChecked()))
        except (OSError, ValueError) as exc:
            self.error_label.setText(str(exc)); return
        result = str(written)
        self.accept()
        if callable(self._on_result):
            self._on_result(result)
