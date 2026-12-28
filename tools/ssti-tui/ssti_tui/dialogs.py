"""Qt 6 dialog helpers for ssti-tui (reference tables and chain comparison)."""

from __future__ import annotations

from typing import Any

from .qt_support import ACCENT, QDialog, QHBoxLayout, QLabel, QPlainTextEdit, QVBoxLayout, make_button


class _BaseDialog(QDialog):
    def __init__(self, master: Any, title: str, width: int = 840, height: int = 600) -> None:
        super().__init__(master)
        self.setWindowTitle(title)
        self.resize(width, height)
        self.body = QVBoxLayout(self)
        head = QLabel(title)
        head.setStyleSheet(f"color: {ACCENT}; font-weight: bold;")
        self.body.addWidget(head)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.body.addWidget(self.text, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(make_button("关闭", self.accept, primary=True))
        self.body.addLayout(row)


class ReferenceDialog(_BaseDialog):
    def __init__(self, master: Any, controller: Any, initial_tab: str = "engine") -> None:
        super().__init__(master, "速查 · 参考")
        parts = []
        if hasattr(controller, "engine_summary_full"):
            parts.append(controller.engine_summary_full)
        if hasattr(controller, "fingerprint_text"):
            parts.append(controller.fingerprint_text)
        if hasattr(controller, "chain_detail_text") and controller.chain_detail_text:
            parts.append(controller.chain_detail_text)
        self.text.setPlainText("\n\n".join(p for p in parts if p))


class ChainCompareDialog(_BaseDialog):
    def __init__(self, master: Any, controller: Any, initial_chain: str | None = None) -> None:
        super().__init__(master, "链对比")
        text = ""
        try:
            text = controller.format_chain_compare(initial_chain)
        except Exception:
            text = str(controller.chain_detail_text or "")
        self.text.setPlainText(text)
