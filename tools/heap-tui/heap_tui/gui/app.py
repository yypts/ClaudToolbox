"""Qt 6 (PySide6) desktop GUI for heap-tui."""

from __future__ import annotations

from .qt_support import Qt

from typing import Any

from .qt_support import (
    ACCENT, CARD, ERR, MUTED, OK, PANEL, TEXT, WARN,
    FontScale, QCheckBox, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QPlainTextEdit,
    QScrollArea, QSplitter, QTabWidget, QVBoxLayout, QWidget, clear_layout,
    ensure_qapp, fit_window, make_button,
)
from ..controller import HeapController
from ..core.model import HeapState, SimulatedAddress
from ..core.version import SUPPORTED_VERSIONS
from ..editor_helpers import fit_data_length, parse_fill_byte, parse_target_length, repeat_data_to_length
from ..formatting import (
    bin_summary, build_bin_entries, chunk_detail_lines, chunk_header_text,
    format_bins, format_issues, format_path_detail, format_sim_detail, heap_summary,
    path_status_text, sim_content_summary,
)
from ..hexedit import (
    format_bytes_field, format_data, format_hex_bytes, format_ptr_field,
    parse_addr, parse_bytes_field, parse_data, parse_hex_bytes, parse_ptr_field,
    parse_size, parse_uint,
)


def _format_editor_data(data: bytes, mode: str) -> str:
    if mode == "ascii":
        return "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return format_data(data, mode)


def _parse_editor_data(text: str, mode: str, original: bytes | None = None) -> bytes:
    if mode == "ascii":
        try:
            encoded = text.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise ValueError("ASCII 模式仅支持 Latin-1 字符") from exc
        # ASCII 视图把不可打印字节显示为 '.'；长度未变时把未修改位置的 '.'
        # 还原为原始字节，避免切换模式或重新应用时破坏二进制数据。
        if original is not None and len(encoded) == len(original):
            merged = bytearray(encoded)
            for index, (char, orig_byte) in enumerate(zip(text, original)):
                if char == "." and not (32 <= orig_byte < 127) and orig_byte != 0x2E:
                    merged[index] = orig_byte
            return bytes(merged)
        return encoded
    return parse_data(text, mode)
from ..presets import Preset
from ..safe_link import encode_preview
from ..sim_templates import TEMPLATE_ORDER, template_label

ARCH_CHOICES = [("x86_64（详细建模）", "x86_64"), ("i386（占位）", "i386"), ("aarch64（占位）", "aarch64")]


def open_bin_inspector_dialog(master, state: HeapState, on_select=None) -> QDialog:
    dialog = QDialog(master)
    dialog.setWindowTitle("Bin 检查器")
    dialog.resize(920, 640)
    layout = QVBoxLayout(dialog)
    title = QLabel("Bin 检查器"); title.setStyleSheet("color: #7dd3fc; font-weight: bold;")
    layout.addWidget(title)
    entries = build_bin_entries(state)
    summary = QLabel(bin_summary(state, entries)); summary.setWordWrap(True)
    summary.setStyleSheet("color: #94a3b8;"); layout.addWidget(summary)
    list_widget = QListWidget()
    for entry in entries:
        item = QListWidgetItem(
            f"{entry.bin_label}   {entry.count_text}   {entry.chain_pos}   {entry.chunk_id}   "
            f"{entry.addr}   {entry.size}   {entry.state}   {entry.note}"
        )
        item.setData(0x0100, entry.chunk_id)
        list_widget.addItem(item)
    layout.addWidget(list_widget, 1)
    hint = QLabel("链位按 head → tail 排列。双击一行会定位到该 chunk 并关闭检查器；Esc 或 F2 关闭。")
    hint.setWordWrap(True); hint.setStyleSheet("color: #94a3b8;"); layout.addWidget(hint)

    def choose() -> None:
        item = list_widget.currentItem()
        if item is None:
            return
        chunk_id = item.data(0x0100)
        dialog.accept()
        if callable(on_select):
            on_select(chunk_id)

    list_widget.itemDoubleClicked.connect(lambda _i: choose())
    buttons = QHBoxLayout(); buttons.addStretch(1)
    buttons.addWidget(make_button("关闭（Esc）", dialog.reject))
    buttons.addWidget(make_button("定位所选", choose, primary=True))
    layout.addLayout(buttons)
    dialog.exec()
    return dialog


class HeapGuiApp(QMainWindow):
    """Four-column heap modelling and attack feasibility workbench (Qt 6)."""

    def __init__(self, state: HeapState | None = None) -> None:
        self._qapp = ensure_qapp("heap-tui")
        super().__init__()
        self.controller = HeapController(state)
        self._font = FontScale(self._qapp, self)
        self._syncing = False
        self._loading_editor = False
        self._loaded_chunk_id: str | None = None
        self._loaded_sim_id: str | None = None
        self.setWindowTitle("heap-tui")
        fit_window(self, 1560, 900)
        self._build_ui()
        self._bind_shortcuts()
        self.refresh_all()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(8, 6, 8, 8); outer.setSpacing(6)
        banner = QLabel(
            "heap-tui ｜ glibc 堆布局建模 + 模拟地址空间 + 攻击可行性推演 ｜ "
            "仅限授权测试 · 所有地址均为占位符 · F2 Bin 检查器 · Ctrl+Q 退出"
        )
        banner.setStyleSheet(f"color: {ACCENT}; font-weight: bold; background: {CARD}; padding: 5px;")
        outer.addWidget(banner)
        splitter = QSplitter(); splitter.setChildrenCollapsible(False)
        outer.addWidget(splitter, 1)

        # col0: ops
        ops = QFrame(); ops.setObjectName("panel"); ops.setMinimumWidth(320)
        ol = QVBoxLayout(ops); ol.setContentsMargins(6, 6, 6, 6)
        t = QLabel("堆操作"); t.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); ol.addWidget(t)
        self.ops_tabs = QTabWidget()
        ops_tab = QWidget(); opl = QVBoxLayout(ops_tab); opl.setContentsMargins(4, 4, 4, 4)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        w = QWidget(); form = QVBoxLayout(w); form.setAlignment(Qt.AlignmentFlag.AlignTop); form.setSpacing(3)
        def add_form(label, widget):
            form.addWidget(QLabel(label)); form.addWidget(widget)
        self.version_combo = QComboBox(); self.version_combo.addItems(list(SUPPORTED_VERSIONS))
        self.version_combo.currentTextChanged.connect(lambda v: self._apply(lambda: self.controller.change_version(v)))
        add_form("glibc 版本", self.version_combo)
        self.arch_combo = QComboBox()
        for label, value in ARCH_CHOICES:
            self.arch_combo.addItem(label, value)
        self.arch_combo.currentIndexChanged.connect(lambda _i: self._apply(lambda: self.controller.change_arch(self.arch_combo.currentData())))
        add_form("arch", self.arch_combo)
        self.safe_check = QCheckBox("safe-linking"); self.safe_check.toggled.connect(lambda v: self._apply(lambda: self.controller.set_safe_linking(v)))
        form.addWidget(self.safe_check)
        self.tcache_check = QCheckBox("tcache 启用"); self.tcache_check.toggled.connect(lambda v: self._apply(lambda: self.controller.set_tcache_ui(v)))
        form.addWidget(self.tcache_check)
        self.top_check = QCheckBox("top.size 可控"); self.top_check.toggled.connect(lambda v: self._apply(lambda: self.controller.set_top_writable(v)))
        form.addWidget(self.top_check)
        self.version_notes = QLabel(""); self.version_notes.setWordWrap(True); self.version_notes.setStyleSheet(f"color: {MUTED};")
        form.addWidget(self.version_notes)
        self.target_entry, target_widget = self._row_with_button("0x7f....（占位）", "设定", self._on_set_target)
        add_form("target_info['TARGET']", target_widget)
        form.addWidget(QLabel("malloc(request)"))
        self.malloc_entry, malloc_widget = self._row_with_button("0x40 / 64", "malloc", self._on_malloc)
        form.addWidget(malloc_widget)
        form.addWidget(QLabel("free(chunk)"))
        self.free_entry, free_widget = self._row_with_button("0", "free", self._on_free)
        form.addWidget(free_widget)
        form.addWidget(QLabel("edit(chunk, data)"))
        row = QHBoxLayout()
        self.edit_id_entry = QLineEdit(); self.edit_id_entry.setPlaceholderText("0"); self.edit_id_entry.setMaximumWidth(80)
        row.addWidget(self.edit_id_entry)
        self.edit_data_entry = QLineEdit(); self.edit_data_entry.setPlaceholderText("ascii:ABCD 或 hex:4142")
        row.addWidget(self.edit_data_entry, 1)
        row.addWidget(make_button("edit", self._on_edit))
        row_widget = QWidget(); row_widget.setLayout(row); form.addWidget(row_widget)
        form.addWidget(make_button("+ 手动添加 chunk", self._apply_action(self.controller.add_manual_chunk)))
        self.preset_list = QListWidget(); self.preset_list.setUniformItemSizes(True); self.preset_list.setMaximumHeight(150)
        for preset in self.controller.presets:
            steps = " → ".join(preset.steps)
            item = QListWidgetItem(f"{preset.name}\n{steps}")
            item.setData(0x0100, preset.id); item.setToolTip(preset.description)
            self.preset_list.addItem(item)
        self.preset_list.itemClicked.connect(self._on_preset_clicked)
        form.addWidget(QLabel("快速布局模板（点击套用）")); form.addWidget(self.preset_list)
        form.addWidget(QLabel("bin 视图"))
        self.bin_box = QPlainTextEdit(); self.bin_box.setReadOnly(True); self.bin_box.setMaximumHeight(110)
        form.addWidget(self.bin_box)
        scroll.setWidget(w); opl.addWidget(scroll)
        self.ops_tabs.addTab(ops_tab, "操作区")
        ol.addWidget(self.ops_tabs)
        splitter.addWidget(ops)

        # col1: heap list
        heap_col = QFrame(); heap_col.setObjectName("panel"); heap_col.setMinimumWidth(300)
        hl = QVBoxLayout(heap_col); hl.setContentsMargins(6, 6, 6, 6)
        ht = QLabel("堆布局（地址顺序）"); ht.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); hl.addWidget(ht)
        self.heap_summary_label = QLabel(""); self.heap_summary_label.setWordWrap(True); self.heap_summary_label.setStyleSheet(f"color: {MUTED};")
        hl.addWidget(self.heap_summary_label)
        self.heap_list = QListWidget(); self.heap_list.setUniformItemSizes(True)
        self.heap_list.itemClicked.connect(self._on_heap_clicked)
        hl.addWidget(self.heap_list, 1)
        self.chunk_detail_box = QPlainTextEdit(); self.chunk_detail_box.setReadOnly(True); self.chunk_detail_box.setMaximumHeight(130)
        hl.addWidget(self.chunk_detail_box)
        splitter.addWidget(heap_col)

        # col2: center tabs
        center = QFrame(); center.setObjectName("panel"); center.setMinimumWidth(420)
        cl = QVBoxLayout(center); cl.setContentsMargins(6, 6, 6, 6)
        ct = QLabel("块编辑 / 模拟地址"); ct.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); cl.addWidget(ct)
        self.center_tabs = QTabWidget()
        editor_tab = QWidget(); edl = QVBoxLayout(editor_tab); edl.setContentsMargins(4, 4, 4, 4)
        es = QScrollArea(); es.setWidgetResizable(True); ew = QWidget(); ef = QVBoxLayout(ew); ef.setAlignment(Qt.AlignmentFlag.AlignTop); ef.setSpacing(3)
        self._editor_form = ef
        def efield(label, widget):
            ef.addWidget(QLabel(label)); ef.addWidget(widget); return widget
        self.chunk_combo = QComboBox(); self.chunk_combo.currentTextChanged.connect(self._on_chunk_combo)
        efield("选择 chunk", self.chunk_combo)
        self.addr_edit = QLineEdit(); efield("addr（占位字符串）", self.addr_edit)
        self.size_edit = QLineEdit(); efield("size", self.size_edit)
        self.prev_size_edit = QLineEdit(); efield("prev_size", self.prev_size_edit)
        self.prev_hint = QLabel(""); self.prev_hint.setStyleSheet(f"color: {MUTED};"); ef.addWidget(self.prev_hint)
        row = QHBoxLayout()
        self.in_use_check = QCheckBox("in_use")
        row.addWidget(self.in_use_check)
        self.bin_edit = QLineEdit(); self.bin_edit.setPlaceholderText("bin（仅标签）")
        row.addWidget(self.bin_edit, 1)
        rw = QWidget(); rw.setLayout(row); ef.addWidget(rw)
        self.fd_edit = QLineEdit(); efield("fd（十六进制字节）", self.fd_edit)
        self.bk_edit = QLineEdit(); efield("bk", self.bk_edit)
        self.fdn_edit = QLineEdit(); efield("fd_nextsize", self.fdn_edit)
        self.bkn_edit = QLineEdit(); efield("bk_nextsize", self.bkn_edit)
        self.tcache_key_edit = QLineEdit(); efield("tcache_key", self.tcache_key_edit)
        self.notes_edit = QLineEdit(); efield("notes", self.notes_edit)
        data_header = QHBoxLayout()
        data_header.addWidget(QLabel("data")); data_header.addStretch(1)
        self.mode_combo = QComboBox(); self.mode_combo.addItems(["hex", "ascii", "int"])
        self.mode_combo.currentTextChanged.connect(self._on_mode_changed)
        data_header.addWidget(self.mode_combo)
        dh = QWidget(); dh.setLayout(data_header); ef.addWidget(dh)
        self.data_box = QPlainTextEdit(); self.data_box.setMaximumHeight(90); ef.addWidget(self.data_box)
        self.data_hint = QLabel(""); self.data_hint.setStyleSheet(f"color: {MUTED};"); ef.addWidget(self.data_hint)
        len_row = QHBoxLayout()
        len_row.addWidget(QLabel("目标长度"))
        self.target_len_edit = QLineEdit(); self.target_len_edit.setMaximumWidth(70); self.target_len_edit.setPlaceholderText("如 0x40")
        len_row.addWidget(self.target_len_edit)
        len_row.addWidget(QLabel("填充字节"))
        self.fill_edit = QLineEdit(); self.fill_edit.setMaximumWidth(50); self.fill_edit.setPlaceholderText("00")
        len_row.addWidget(self.fill_edit)
        len_row.addWidget(make_button("填充/截断", self._on_pad))
        len_row.addWidget(make_button("重复", self._on_repeat))
        lrw = QWidget(); lrw.setLayout(len_row); ef.addWidget(lrw)
        ef.addWidget(make_button("应用修改", self._on_apply_chunk, primary=True))
        btn_row = QHBoxLayout()
        btn_row.addWidget(make_button("清除 tcache_key", self._on_clear_key))
        btn_row.addWidget(make_button("复制 data", self._copy_data))
        btn_row.addWidget(make_button("复制概览", self._copy_chunk))
        brw = QWidget(); brw.setLayout(btn_row); ef.addWidget(brw)
        es.setWidget(ew); edl.addWidget(es)
        self.center_tabs.addTab(editor_tab, "块编辑")

        sim_tab = QWidget(); siml = QVBoxLayout(sim_tab); siml.setContentsMargins(4, 4, 4, 4)
        sims = QScrollArea(); sims.setWidgetResizable(True); simw = QWidget(); simf = QVBoxLayout(simw); simf.setAlignment(Qt.AlignmentFlag.AlignTop); simf.setSpacing(3)
        self.sim_list = QListWidget(); self.sim_list.setMaximumHeight(110); self.sim_list.itemClicked.connect(self._on_sim_clicked)
        simf.addWidget(self.sim_list)
        add_row = QHBoxLayout()
        add_row.addWidget(make_button("+ 添加模拟地址", self._sim_add_blank))
        self.sim_template_combo = QComboBox()
        for key in TEMPLATE_ORDER:
            self.sim_template_combo.addItem(template_label(key), key)
        add_row.addWidget(self.sim_template_combo, 1)
        add_row.addWidget(make_button("从模板添加", self._sim_add_template))
        arw = QWidget(); arw.setLayout(add_row); simf.addWidget(arw)
        self.sim_id_edit = QLineEdit(); efield_sim = lambda label, widget: (simf.addWidget(QLabel(label)), simf.addWidget(widget), widget)[2]
        self.sim_id_edit = efield_sim("模拟地址 id", QLineEdit())
        self.sim_addr_edit = efield_sim("addr（占位地址）", QLineEdit())
        row = QHBoxLayout()
        self.sim_region_combo = QComboBox(); self.sim_region_combo.addItems(["stack", "heap", "libc", "got", "hook", "other"])
        row.addWidget(self.sim_region_combo)
        self.sim_semantic_combo = QComboBox()
        self.sim_semantic_combo.addItems(["stack_leak", "stack_fake_chunk", "stack_return_addr", "got_entry", "hook_slot", "libc_data", "heap_target", "target_write", "unknown"])
        row.addWidget(self.sim_semantic_combo, 1)
        rw2 = QWidget(); rw2.setLayout(row); simf.addWidget(rw2)
        self.sim_size_edit = efield_sim("size", QLineEdit())
        flags = QHBoxLayout()
        self.sim_writable_check = QCheckBox("writable"); flags.addWidget(self.sim_writable_check)
        self.sim_leakable_check = QCheckBox("leakable"); flags.addWidget(self.sim_leakable_check)
        flw = QWidget(); flw.setLayout(flags); simf.addWidget(flw)
        self.sim_notes_edit = efield_sim("notes", QLineEdit())
        self.sim_content_box = efield_sim("content（十六进制，如 4142）", QPlainTextEdit())
        self.sim_content_box.setMaximumHeight(80)
        self.sim_detail_label = QLabel(""); self.sim_detail_label.setWordWrap(True); self.sim_detail_label.setStyleSheet(f"color: {MUTED};")
        simf.addWidget(self.sim_detail_label)
        sim_btns = QHBoxLayout()
        sim_btns.addWidget(make_button("保存模拟地址", self._sim_save, primary=True))
        sim_btns.addWidget(make_button("删除", self._sim_delete, danger=True))
        sim_btns.addWidget(make_button("复制 content", self._sim_copy_content))
        sim_btns.addWidget(make_button("复制详情", self._sim_copy_detail))
        sbw = QWidget(); sbw.setLayout(sim_btns); simf.addWidget(sbw)
        sims.setWidget(simw); siml.addWidget(sims)
        self.center_tabs.addTab(sim_tab, "模拟地址")
        cl.addWidget(self.center_tabs)
        splitter.addWidget(center)

        # col3: analysis
        analysis = QFrame(); analysis.setObjectName("panel"); analysis.setMinimumWidth(360)
        al = QVBoxLayout(analysis); al.setContentsMargins(6, 6, 6, 6)
        at = QLabel("攻击可行性分析"); at.setStyleSheet(f"color: {ACCENT}; font-weight: bold;"); al.addWidget(at)
        self.analysis_tabs = QTabWidget()
        paths_tab = QWidget(); ptl = QVBoxLayout(paths_tab); ptl.setContentsMargins(4, 4, 4, 4)
        self.path_summary_label = QLabel(""); self.path_summary_label.setWordWrap(True); self.path_summary_label.setStyleSheet(f"color: {MUTED};")
        ptl.addWidget(self.path_summary_label)
        self.path_list = QListWidget(); self.path_list.setUniformItemSizes(True); self.path_list.itemClicked.connect(self._on_path_clicked)
        ptl.addWidget(self.path_list, 1)
        ph = QHBoxLayout(); ph.addWidget(QLabel("选中路径详情"), 1)
        ph.addWidget(make_button("复制详情", self._copy_path_detail))
        phw = QWidget(); phw.setLayout(ph); ptl.addWidget(phw)
        self.path_detail_box = QPlainTextEdit(); self.path_detail_box.setReadOnly(True)
        ptl.addWidget(self.path_detail_box, 1)
        ah = QHBoxLayout()
        self.add_missing_button = make_button("+ 一键添加缺失模拟地址", self._on_add_missing, primary=True)
        ah.addWidget(self.add_missing_button); ah.addStretch(1)
        ahw = QWidget(); ahw.setLayout(ah); ptl.addWidget(ahw)
        self.feedback_label = QLabel(""); self.feedback_label.setWordWrap(True); self.feedback_label.setStyleSheet(f"color: {WARN};")
        ptl.addWidget(self.feedback_label)
        self.analysis_tabs.addTab(paths_tab, "可行路径")

        issues_tab = QWidget(); il = QVBoxLayout(issues_tab); il.setContentsMargins(4, 4, 4, 4)
        il.addWidget(make_button("复制一致性结果", self._copy_issues))
        self.issues_box = QPlainTextEdit(); self.issues_box.setReadOnly(True); il.addWidget(self.issues_box, 1)
        self.analysis_tabs.addTab(issues_tab, "不一致项")

        bin_tab = QWidget(); bl = QVBoxLayout(bin_tab); bl.setContentsMargins(4, 4, 4, 4)
        bl.addWidget(make_button("复制 bin 视图", self._copy_bins))
        self.bin_tab_box = QPlainTextEdit(); self.bin_tab_box.setReadOnly(True); bl.addWidget(self.bin_tab_box, 1)
        self.analysis_tabs.addTab(bin_tab, "bin")

        sl_tab = QWidget(); sll = QVBoxLayout(sl_tab); sll.setContentsMargins(4, 4, 4, 4)
        sll.addWidget(QLabel("pos（占位地址）"))
        self.sl_pos_edit = QLineEdit(); self.sl_pos_edit.setPlaceholderText("例如 0x7f0000001000"); sll.addWidget(self.sl_pos_edit)
        sll.addWidget(QLabel("target（占位目标）"))
        self.sl_target_edit = QLineEdit(); self.sl_target_edit.setPlaceholderText("例如 0x7f0000002000"); sll.addWidget(self.sl_target_edit)
        sl_row = QHBoxLayout(); sl_row.addWidget(make_button("计算", self._on_calc_safelink, primary=True)); sl_row.addWidget(make_button("复制结果", self._copy_safelink))
        slw = QWidget(); slw.setLayout(sl_row); sll.addWidget(slw)
        self.sl_result = QPlainTextEdit(); self.sl_result.setReadOnly(True); self.sl_result.setMaximumHeight(180); sll.addWidget(self.sl_result)
        self.analysis_tabs.addTab(sl_tab, "safe-linking")
        al.addWidget(self.analysis_tabs)
        splitter.addWidget(analysis)
        splitter.setSizes([340, 300, 480, 400])

        self.status_label = QLabel(""); self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px;")
        outer.addWidget(self.status_label)

    def _row_with_button(self, placeholder: str, label: str, callback):
        row = QHBoxLayout()
        edit = QLineEdit(); edit.setPlaceholderText(placeholder)
        row.addWidget(edit, 1); row.addWidget(make_button(label, callback))
        holder = QWidget(); holder.setLayout(row)
        return edit, holder

    def _bind_shortcuts(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtGui import QKeySequence, QShortcut
        for keys, cb in (
            ("Ctrl+Q", self.close), ("Ctrl+R", self.recompute), ("F2", self.open_bin_inspector),
        ):
            sc = QShortcut(QKeySequence(keys), self)
            sc.setContext(Qt.ShortcutContext.ApplicationShortcut)
            sc.activated.connect(cb)

    # ------------------------------------------------------------- actions
    def _apply(self, action) -> None:
        if self._syncing:
            return
        action()
        self.refresh_all()

    def _apply_action(self, action):
        def wrapped():
            self._apply(action)
        return wrapped

    def recompute(self) -> None:
        self.controller.recompute()
        self.refresh_all()

    def _on_set_target(self) -> None:
        self._apply(lambda: self.controller.set_target(self.target_entry.text()))

    def _on_malloc(self) -> None:
        self._apply(lambda: self.controller.do_malloc(self.malloc_entry.text()))

    def _on_free(self) -> None:
        self._apply(lambda: self.controller.do_free(self.free_entry.text()))

    def _on_edit(self) -> None:
        self._apply(lambda: self.controller.do_edit(self.edit_id_entry.text(), self.edit_data_entry.text()))

    def _on_preset_clicked(self, item: QListWidgetItem) -> None:
        pid = item.data(0x0100)
        if pid:
            self._apply(lambda: self.controller.apply_preset(pid))

    def _on_heap_clicked(self, item: QListWidgetItem) -> None:
        cid = item.data(0x0100)
        if cid:
            self.controller.select_chunk(cid)
            self.refresh_all()

    def _on_chunk_combo(self, label: str) -> None:
        if self._loading_editor:
            return
        cid = self.chunk_combo.currentData()
        if cid:
            self.controller.select_chunk(cid)
            self.refresh_all()

    def _on_path_clicked(self, item: QListWidgetItem) -> None:
        pid = item.data(0x0100)
        if pid:
            self.controller.select_path(pid)
            self.refresh_all()

    def _on_add_missing(self) -> None:
        self._apply_action(self.controller.add_missing_for_selected_path)()

    def _on_calc_safelink(self) -> None:
        self.sl_result.setPlainText(encode_preview(self.sl_pos_edit.text(), self.sl_target_edit.text()))

    def open_bin_inspector(self) -> None:
        open_bin_inspector_dialog(self, self.controller.state, on_select=self._on_bin_selected)

    def _on_bin_selected(self, chunk_id: str | None) -> None:
        self.controller.locate_chunk_from_bin_inspector(chunk_id)
        self.refresh_all()

    # ---- chunk editor ----
    def _load_chunk(self, chunk_id: str) -> None:
        chunk = self.controller.state.chunks.get(chunk_id)
        self._loading_editor = True
        try:
            if chunk is None:
                for w in (self.addr_edit, self.size_edit, self.prev_size_edit, self.bin_edit, self.fd_edit, self.bk_edit, self.fdn_edit, self.bkn_edit, self.tcache_key_edit, self.notes_edit):
                    w.clear()
                self.data_box.setPlainText(""); self.in_use_check.setChecked(False)
                self.prev_hint.setText(""); self.data_hint.setText("")
                return
            self.addr_edit.setText(chunk.addr)
            self.size_edit.setText(hex(chunk.size))
            self.prev_size_edit.setText(hex(chunk.prev_size))
            self.in_use_check.setChecked(bool(chunk.in_use))
            self.bin_edit.setText(str(getattr(chunk, "bin", "") or ""))
            self.fd_edit.setText(format_bytes_field(chunk.fd))
            self.bk_edit.setText(format_bytes_field(chunk.bk))
            self.fdn_edit.setText(format_bytes_field(chunk.fd_nextsize))
            self.bkn_edit.setText(format_bytes_field(chunk.bk_nextsize))
            self.tcache_key_edit.setText(format_bytes_field(chunk.tcache_key))
            self.notes_edit.setText(chunk.notes or "")
            self.data_box.setPlainText(_format_editor_data(chunk.data, self.mode_combo.currentText()))
            self.prev_hint.setText(f"id={chunk.id}  size={chunk.size:#x}  in_use={chunk.in_use}")
            mode_note = "ASCII 视图中不可打印字节显示为 .；应用时按实际输入文本写入" if self.mode_combo.currentText() == "ascii" else ""
            self.data_hint.setText(f"当前 data 长度 {len(chunk.data)} 字节（{len(chunk.data):#x}）" + (f" · {mode_note}" if mode_note else ""))
            self.target_len_edit.setText(hex(len(chunk.data)) if chunk.data else "")
        finally:
            self._loading_editor = False

    def _on_mode_changed(self, mode: str) -> None:
        chunk = self.controller.state.chunks.get(self.controller.selected_chunk_id or "")
        if self._loading_editor:
            return
        old_mode = getattr(self, "_data_mode", self.mode_combo.itemText(max(0, self.mode_combo.currentIndex() - 1)))
        data = None
        if chunk is not None:
            try:
                data = _parse_editor_data(self.data_box.toPlainText(), old_mode, chunk.data)
            except Exception:
                data = chunk.data
        self._loading_editor = True
        try:
            if data is not None:
                self.data_box.setPlainText(_format_editor_data(data, mode))
            self._data_mode = mode
            mode_note = "ASCII 视图：不可打印字节显示为 .；应用时按输入文本写入" if mode == "ascii" else ""
            self.data_hint.setText(f"数据模式：{mode}" + (f" · {mode_note}" if mode_note else ""))
        finally:
            self._loading_editor = False

    def _current_data(self) -> bytes:
        try:
            mode = self.mode_combo.currentText()
            chunk = self.controller.state.chunks.get(self.controller.selected_chunk_id or "")
            original = chunk.data if chunk is not None else None
            return _parse_editor_data(self.data_box.toPlainText(), mode, original)
        except Exception as exc:
            self.controller.last_feedback = f"data 解析失败：{exc}"
            return b""

    def _on_pad(self) -> None:
        try:
            data = self._current_data()
            target = parse_target_length(self.target_len_edit.text())
            fill = parse_fill_byte(self.fill_edit.text())
            new_data = fit_data_length(data, target, fill)
            self.data_box.setPlainText(_format_editor_data(new_data, self.mode_combo.currentText()))
            self.data_hint.setText(f"当前 data 长度 {len(new_data)} 字节（{len(new_data):#x}）")
        except Exception as exc:
            self.controller.last_feedback = f"填充/截断失败：{exc}"
            self.refresh_all()

    def _on_repeat(self) -> None:
        try:
            data = self._current_data()
            target = parse_target_length(self.target_len_edit.text()) or len(data)
            fill = parse_fill_byte(self.fill_edit.text())
            new_data = repeat_data_to_length(data, target, fill)
            self.data_box.setPlainText(_format_editor_data(new_data, self.mode_combo.currentText()))
        except Exception as exc:
            self.controller.last_feedback = f"重复失败：{exc}"
            self.refresh_all()

    def _on_apply_chunk(self) -> None:
        cid = self.controller.selected_chunk_id
        if not cid:
            return
        try:
            fields: dict[str, Any] = {
                "addr": self.addr_edit.text().strip(),
                "size": parse_size(self.size_edit.text()),
                "prev_size": parse_uint(self.prev_size_edit.text()),
                "in_use": bool(self.in_use_check.isChecked()),
                "bin": self.bin_edit.text().strip(),
                "fd": parse_bytes_field(self.fd_edit.text()),
                "bk": parse_bytes_field(self.bk_edit.text()),
                "fd_nextsize": parse_bytes_field(self.fdn_edit.text()),
                "bk_nextsize": parse_bytes_field(self.bkn_edit.text()),
                "notes": self.notes_edit.text(),
            }
            fields["tcache_key"] = parse_bytes_field(self.tcache_key_edit.text())
            target = parse_target_length(self.target_len_edit.text())
            data = self._current_data()
            if target is not None:
                data = fit_data_length(data, target, parse_fill_byte(self.fill_edit.text()))
            fields["data"] = data
        except Exception as exc:
            self.controller.last_feedback = f"字段解析失败：{exc}"
            self.refresh_all(); return
        self.controller.update_chunk(cid, fields)
        self.refresh_all()

    def _on_clear_key(self) -> None:
        cid = self.controller.selected_chunk_id
        if cid:
            self.controller.clear_tcache_key(cid)
            self.refresh_all()

    def _copy_data(self) -> None:
        self._qapp.clipboard().setText(self.data_box.toPlainText())
        self.controller.last_feedback = "已复制 data 内容"
        self.refresh_all()

    def _copy_chunk(self) -> None:
        chunk = self.controller.state.chunks.get(self.controller.selected_chunk_id or "")
        if chunk is None:
            return
        lines = chunk_detail_lines(self.controller.state, chunk)
        self._qapp.clipboard().setText("\n".join(lines))
        self.controller.last_feedback = f"已复制 {chunk.id} 块概览"
        self.refresh_all()

    # ---- simulated addresses ----
    def _on_sim_clicked(self, item: QListWidgetItem) -> None:
        sid = item.data(0x0100)
        if sid:
            self.controller.select_sim(sid)
            self.refresh_all()

    def _sim_add_blank(self) -> None:
        self.controller.add_sim_blank(); self.refresh_all()

    def _sim_add_template(self) -> None:
        key = self.sim_template_combo.currentData()
        if key:
            self.controller.add_sim_template(key); self.refresh_all()

    def _load_sim(self, sim: SimulatedAddress | None) -> None:
        self._loading_editor = True
        try:
            if sim is None:
                for w in (self.sim_id_edit, self.sim_addr_edit, self.sim_size_edit, self.sim_notes_edit):
                    w.clear()
                self.sim_content_box.clear()
                self.sim_detail_label.setText("")
                return
            self.sim_id_edit.setText(sim.id)
            self.sim_addr_edit.setText(sim.addr)
            idx = self.sim_region_combo.findText(sim.region)
            if idx >= 0: self.sim_region_combo.setCurrentIndex(idx)
            idx = self.sim_semantic_combo.findText(sim.semantic)
            if idx >= 0: self.sim_semantic_combo.setCurrentIndex(idx)
            self.sim_size_edit.setText(hex(sim.size))
            self.sim_writable_check.setChecked(bool(sim.writable))
            self.sim_leakable_check.setChecked(bool(sim.leakable))
            self.sim_notes_edit.setText(sim.notes or "")
            self.sim_content_box.setPlainText(format_hex_bytes(sim.content))
            self.sim_detail_label.setText(format_sim_detail(sim))
        finally:
            self._loading_editor = False

    def _sim_save(self) -> None:
        old_id = self.controller.selected_sim_id
        if not old_id:
            self.controller.last_feedback = "请先选择一个模拟地址"
            self.refresh_all(); return
        try:
            sim = SimulatedAddress(
                id=self.sim_id_edit.text().strip(),
                addr=self.sim_addr_edit.text().strip(),
                region=self.sim_region_combo.currentText(),
                size=parse_size(self.sim_size_edit.text()),
                content=parse_hex_bytes(self.sim_content_box.toPlainText()),
                semantic=self.sim_semantic_combo.currentText(),
                writable=bool(self.sim_writable_check.isChecked()),
                leakable=bool(self.sim_leakable_check.isChecked()),
                notes=self.sim_notes_edit.text(),
            )
        except Exception as exc:
            self.controller.last_feedback = f"模拟地址字段无效：{exc}"
            self.refresh_all(); return
        self.controller.update_simulated(old_id, sim)
        self.refresh_all()

    def _sim_delete(self) -> None:
        sid = self.controller.selected_sim_id
        if sid:
            self.controller.delete_simulated(sid); self.refresh_all()

    def _sim_copy_content(self) -> None:
        self._qapp.clipboard().setText(self.sim_content_box.toPlainText())
        self.controller.last_feedback = "已复制模拟地址 content"
        self.refresh_all()

    def _sim_copy_detail(self) -> None:
        sim = self.controller.selected_sim()
        if sim is not None:
            self._qapp.clipboard().setText(format_sim_detail(sim))
            self.controller.last_feedback = "已复制模拟地址详情"
            self.refresh_all()

    # ---- copies ----
    def _copy_text(self, text: str, label: str) -> None:
        if not text:
            self.controller.last_feedback = f"{label}为空，没有可复制的内容"; self.refresh_all(); return
        self._qapp.clipboard().setText(text)
        self.controller.last_feedback = f"已复制{label}（{len(text)} 字符）"
        self.refresh_all()

    def _copy_path_detail(self) -> None:
        self._copy_text(self.path_detail_box.toPlainText(), "路径详情")

    def _copy_issues(self) -> None:
        self._copy_text(self.issues_box.toPlainText(), "一致性检查结果")

    def _copy_bins(self) -> None:
        self._copy_text(self.bin_tab_box.toPlainText(), "bin 视图")

    def _copy_safelink(self) -> None:
        self._copy_text(self.sl_result.toPlainText(), "safe-linking 计算结果")

    # --------------------------------------------------------------- render
    def _refresh_status(self) -> None:
        self.status_label.setText(self.controller.status_text())
        color = WARN if self.controller.issues else TEXT
        self.status_label.setStyleSheet(f"background: {CARD}; padding: 5px 8px; color: {color};")

    def refresh_all(self) -> None:
        ctrl = self.controller
        state = ctrl.state
        self._syncing = True
        try:
            idx = self.version_combo.findText(state.glibc_version)
            if idx >= 0: self.version_combo.setCurrentIndex(idx)
            idx = self.arch_combo.findData(state.arch)
            if idx < 0:
                idx = self.arch_combo.findText(state.arch)
            if idx >= 0: self.arch_combo.setCurrentIndex(idx)
            self.safe_check.setChecked(bool(state.safe_linking))
            self.tcache_check.setChecked(bool(state.tcache_enabled))
            self.top_check.setChecked(bool(state.target_info.get("top_writable", True)))
            target_value = str(state.target_info.get("TARGET", "") or "")
            if self.target_entry.text().strip() != target_value:
                self.target_entry.setText(target_value)
            from ..core.version import get_features
            feats = get_features(state.glibc_version)
            self.version_notes.setText(feats.notes)
        finally:
            self._syncing = False

        self.heap_summary_label.setText(heap_summary(state))
        self.heap_list.clear()
        for chunk in state.chunk_list_sorted():
            item = QListWidgetItem(chunk_header_text(state, chunk))
            item.setData(0x0100, chunk.id)
            self.heap_list.addItem(item)
            if chunk.id == ctrl.selected_chunk_id:
                self.heap_list.setCurrentItem(item)
        selected_chunk = state.chunks.get(ctrl.selected_chunk_id or "")
        if selected_chunk is not None:
            self.chunk_detail_box.setPlainText("\n".join(chunk_detail_lines(state, selected_chunk)))
        else:
            self.chunk_detail_box.setPlainText("")
        # chunk combo
        self._loading_editor = True
        try:
            self.chunk_combo.clear()
            for chunk in state.chunk_list_sorted():
                self.chunk_combo.addItem(f"{chunk.id} · {chunk.size:#x}" + (" · TOP" if chunk.id == state.top else ""), chunk.id)
            idx = self.chunk_combo.findData(ctrl.selected_chunk_id)
            if idx >= 0: self.chunk_combo.setCurrentIndex(idx)
        finally:
            self._loading_editor = False
        if self._loaded_chunk_id != ctrl.selected_chunk_id or True:
            self._loaded_chunk_id = ctrl.selected_chunk_id
            self._load_chunk(ctrl.selected_chunk_id or "")
        # sims
        self.sim_list.clear()
        for sim in state.simulated_addresses:
            item = QListWidgetItem(f"{sim.id} · {sim.region} · {sim.semantic} · addr={sim.addr or '-'}")
            item.setData(0x0100, sim.id)
            self.sim_list.addItem(item)
            if sim.id == ctrl.selected_sim_id:
                self.sim_list.setCurrentItem(item)
        self._load_sim(ctrl.selected_sim())
        # analysis
        counts = ctrl.feasibility_counts()
        paths = ctrl.paths
        self.path_summary_label.setText(
            f"共 {len(paths)} 条 | F {counts['feasible']} P {counts['partial']} B {counts['blocked']} N/A {counts['not_applicable']}"
        )
        self.path_list.clear()
        marks = {"feasible": "✓", "partial": "◐", "blocked": "✗", "not_applicable": "—"}
        for path in paths:
            item = QListWidgetItem(f"{marks.get(path.feasibility, '?')} {path.name}  [{path.feasibility}]")
            item.setData(0x0100, path.id)
            self.path_list.addItem(item)
            if path.id == ctrl.selected_path_id:
                self.path_list.setCurrentItem(item)
        selected_path = ctrl.selected_path()
        if selected_path is not None:
            self.path_detail_box.setPlainText(format_path_detail(selected_path))
            self.add_missing_button.setEnabled(bool(selected_path.missing_simulated))
        else:
            self.path_detail_box.setPlainText("没有可分析的路径。")
            self.add_missing_button.setEnabled(False)
        self.feedback_label.setText(ctrl.last_feedback)
        issues_text = format_issues(ctrl.issues)
        self.issues_box.setPlainText(issues_text)
        bins_text = format_bins(state)
        self.bin_tab_box.setPlainText(bins_text)
        self.bin_box.setPlainText(bins_text)
        self._refresh_status()

    def on_font_scale_changed(self) -> None:
        pass

    def mainloop(self) -> None:
        self.show(); self._qapp.exec()

    run = mainloop


HeapTuiApp = HeapGuiApp
