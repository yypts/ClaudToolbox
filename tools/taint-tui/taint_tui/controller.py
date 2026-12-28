"""UI-independent workbench controller and plain-text renderers for taint-tui."""

from __future__ import annotations

import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from .core.config import AppConfig, default_config_path, load_config
from .core.func_detect import build_function_cfg, function_for_address
from .core.model import AnalysisResult, FunctionInfo, TaintPath, TaintSink, TaintSource
from .core.runner import AnalysisOutcome, analyze_file


def fmt_offset(offset: int | None) -> str:
    if offset is None:
        return "?"
    return f"{offset} (+0x{offset:x})"


def function_name(result: AnalysisResult | None, function_id: str) -> str:
    if result is None:
        return function_id
    func = result.function_by_id(function_id)
    return f"{func.name}@{func.address:#x}" if func is not None else function_id


def source_brief(src: TaintSource | None, result: AnalysisResult | None) -> str:
    if src is None:
        return "?"
    return f"{src.id} [{src.kind}] {src.call_expr} @ {function_name(result, src.function)}"


def sink_brief(sink: TaintSink | None, result: AnalysisResult | None) -> str:
    if sink is None:
        return "?"
    return f"{sink.id} [{sink.kind}] {sink.instruction} @ {function_name(result, sink.function)}"


def source_detail_text(src: TaintSource | None, result: AnalysisResult | None) -> str:
    if src is None:
        return "高亮一行查看输入源详情"
    lines = [
        f"{src.id} {src.kind}  {function_name(result, src.function)} @ {src.address:#x}",
        f"调用: {src.call_expr}",
        f"目标缓冲区: {src.target_buffer}  大小: {'?' if src.buffer_size is None else f'0x{src.buffer_size:x}'}  置信度: {src.confidence}",
    ]
    if src.notes:
        lines.append("备注: " + src.notes)
    return "\n".join(lines)


def sink_detail_text(sink: TaintSink | None, result: AnalysisResult | None) -> str:
    if sink is None:
        return "高亮一行查看 Sink 详情"
    lines = [
        f"{sink.id} {sink.kind}  {function_name(result, sink.function)} @ {sink.address:#x}",
        f"指令: {sink.instruction}",
        f"污点操作数: {sink.tainted_operand}  偏移: {fmt_offset(sink.offset_from_source)}  置信度: {sink.confidence}",
    ]
    if sink.detail:
        lines.append(sink.detail)
    return "\n".join(lines)


def function_detail_text(func: FunctionInfo | None) -> str:
    if func is None:
        return "选中函数查看详情"
    lines = [
        f"{func.name} @ {func.address:#x}  大小 0x{func.size:x}  指令 {func.instructions}  边界置信 {func.confidence}",
        "调用: " + (", ".join(func.calls) if func.calls else "-"),
        "被调用: " + (", ".join(func.called_by) if func.called_by else "-"),
    ]
    if func.notes:
        lines.append(func.notes)
    return "\n".join(lines)


def path_preview_text(path: TaintPath | None, result: AnalysisResult | None, max_steps: int = 12) -> str:
    if path is None:
        return (
            "未选中 TaintPath。\n选择上方一条路径后，这里显示传播摘要；右侧“路径详情”显示完整信息。"
        )
    src = result.source_by_id(path.source) if result else None
    sink = result.sink_by_id(path.sink) if result else None
    lines = [
        f"{path.id} [{path.source_module}] → {path.confidence}",
        "输入源: " + source_brief(src, result),
        "Sink: " + sink_brief(sink, result),
        f"偏移: {fmt_offset(path.offset)}   函数链: " + " → ".join(path.function_chain),
        "分支摘要:",
    ]
    if path.branch_summary:
        lines.extend("  • " + b for b in path.branch_summary)
    else:
        lines.append("  （无）")
    lines.append("传播步骤:")
    steps = path.steps
    shown = steps if len(steps) <= max_steps else steps[: max_steps - 3] + steps[-3:]
    for i, st in enumerate(shown, 1):
        lines.append(f"  {i:02d} {st.address:#x}  {st.mnemonic} {st.op_str}".rstrip())
        lines.append(f"     {st.location}  Δ={fmt_offset(st.offset_delta)}  [{st.confidence}]  {st.effect}")
        if i == max_steps - 3 and len(steps) > max_steps:
            lines.append("  ... 中间步骤省略，完整步骤见右侧路径详情 ...")
    lines.append("限制:")
    lines.extend("  • " + lim for lim in path.limitations)
    lines.append("说明: " + path.explanation)
    snippet = path.snippet
    if len(snippet) > 900:
        snippet = snippet[:890] + "\n…"
    lines.append("代码片段:")
    lines.append(snippet)
    return "\n".join(lines)


def full_detail_text(path: TaintPath | None, result: AnalysisResult | None) -> str:
    if path is None or result is None:
        return (
            "尚未选中传播路径。\n\n"
            "使用方式：\n"
            "1. 左侧“输入源”查看识别出的输入点，点击可定位反汇编；\n"
            "2. 中间“传播路径”选择一条 TaintPath；\n"
            "3. 此处显示完整来源、Sink、步骤、分支、限制与说明。\n\n"
            "本工具只做静态可控性分析：不执行目标二进制、不生成 exploit、不计算 libc 偏移、不生成 ROP 链。"
        )
    src = result.source_by_id(path.source)
    sink = result.sink_by_id(path.sink)
    lines: list[str] = []
    lines.append(f"TAINTPATH  {path.id}  [{path.source_module}]")
    lines.append("")
    lines.append(f"置信度  {path.confidence}")
    lines.append(f"偏移    {fmt_offset(path.offset)}")
    lines.append("函数链  " + " → ".join(path.function_chain))
    lines.append("")
    lines.append("输入源")
    if src is not None:
        lines.append(f"  {src.id}  {src.kind}  ({src.confidence})")
        lines.append(f"  函数: {function_name(result, src.function)} @ {src.address:#x}")
        lines.append(f"  调用: {src.call_expr}")
        size = "?" if src.buffer_size is None else hex(src.buffer_size)
        lines.append(f"  目标缓冲区: {src.target_buffer}   大小: {size}")
        if src.notes:
            lines.append(f"  备注: {src.notes}")
    else:
        lines.append("  （未找到输入源记录）")
    lines.append("")
    lines.append("Sink")
    if sink is not None:
        lines.append(f"  {sink.id}  {sink.kind}  ({sink.confidence})")
        lines.append(f"  函数: {function_name(result, sink.function)} @ {sink.address:#x}")
        lines.append(f"  指令: {sink.instruction}")
        lines.append(f"  污点操作数: {sink.tainted_operand}   偏移: {fmt_offset(sink.offset_from_source)}")
        lines.append(f"  详情: {sink.detail}")
    else:
        lines.append("  （未找到 Sink 记录）")
    lines.append("")
    lines.append("分支摘要")
    if path.branch_summary:
        lines.extend("  • " + b for b in path.branch_summary)
    else:
        lines.append("  （未经过条件分支）")
    lines.append("")
    lines.append("限制 (limitations)")
    lines.extend("  • " + lim for lim in path.limitations)
    lines.append("")
    lines.append(f"传播步骤 ({len(path.steps)})")
    for i, st in enumerate(path.steps, 1):
        lines.append(f"  {i:02d}. {st.address:#x}  {st.mnemonic} {st.op_str}".rstrip())
        lines.append(f"      effect: {st.effect}")
        lines.append(
            f"      location: {st.location}    offset_delta: {fmt_offset(st.offset_delta)}    confidence: {st.confidence}"
        )
    lines.append("")
    lines.append("说明")
    lines.append("  " + path.explanation)
    lines.append("")
    lines.append("关键片段 (snippet)")
    lines.append(path.snippet)
    lines.append("")
    lines.append("声明：以上仅为静态可控性线索，不说明漏洞可利用；未执行目标二进制，未生成 exploit、libc 偏移或 ROP 链。")
    return "\n".join(lines)


class TaintController:
    """State + text views for the static taint workbench."""

    def __init__(
        self,
        binary_path: str,
        *,
        config: AppConfig | None = None,
        config_path: str | None = None,
        use_cache: bool = True,
        angr_override: bool | None = None,
    ) -> None:
        self.binary_path = str(binary_path)
        self.config = config or load_config(config_path)
        if angr_override is not None:
            self.config.angr_enabled = bool(angr_override)
        self.config_path = Path(config_path).expanduser() if config_path else default_config_path()
        self.use_cache = bool(use_cache)
        from .taint.angr_enhance import angr_available

        self.angr_available = angr_available()
        self.outcome: AnalysisOutcome | None = None
        self.static_result: AnalysisResult | None = None
        self.result: AnalysisResult | None = None
        self.cache_hit = False
        self.cache_status = "检查中…"
        self.analysis_in_progress = False
        self.analysis_generation = 0
        self.angr_result: Any = None
        self.angr_running = False
        self.angr_cancel_event: threading.Event | None = None
        self.selected_function_id: str | None = None
        self.selected_path_id: str | None = None
        self.selected_address: int | None = None
        self.current_cfg = None
        self.current_insns: list = []
        self.feedback = "正在初始化…"
        self._started_at = 0.0
        self.last_logs: list[str] = []
        self.logs: list[str] = []
        self.disasm_filter = ""
        self.disasm_title = "未选择函数"
        self.disasm_lines: list[str] = []
        self.disasm_note_map: dict[int, list[str]] = {}
        self.cfg_title = "CFG"
        self.cfg_lines: list[str] = []
        self.path_preview = path_preview_text(None, None)
        self.path_detail = full_detail_text(None, None)
        self.source_detail = "高亮一行查看调用源详情；点击定位反汇编调用点。"
        self.sink_detail = "高亮一行查看 Sink 详情；点击定位反汇编。"
        self.function_detail = "高亮一行查看调用关系；点击切换当前函数并定位反汇编。"
        self.source_preview_cache: dict[str, str] = {}
        self.sink_preview_cache: dict[str, str] = {}
        self.function_preview_cache: dict[str, str] = {}

    # ---------------------------------------------------------------- analysis
    def analyze(self) -> bool:
        """Synchronously run the static analysis (call from a worker thread if desired)."""
        self.analysis_generation += 1
        gen = self.analysis_generation
        self.analysis_in_progress = True
        self._started_at = time.monotonic()
        self.cache_hit = False
        self.cache_status = "分析中…"
        self.feedback = "静态分析运行中（只读文件字节，不执行目标）"
        self.logs = ["[load] 正在分析目标二进制（静态读取，不执行目标进程）…"]
        try:
            outcome = analyze_file(self.binary_path, self.config, use_cache=self.use_cache)
        except Exception as exc:
            self.analysis_in_progress = False
            self.cache_status = "分析失败"
            self.feedback = f"分析失败: {type(exc).__name__}: {exc}"
            self.logs = [f"[error] 分析失败: {type(exc).__name__}: {exc}"]
            self.disasm_title = "分析失败"
            self.disasm_lines = []
            return False
        if gen != self.analysis_generation:
            return False
        self._on_analysis_done(outcome, self.config)
        return True

    def _on_analysis_done(self, outcome: AnalysisOutcome, config: AppConfig) -> None:
        self.outcome = outcome
        self.static_result = outcome.result
        self.result = outcome.result
        self.cache_hit = outcome.cache_hit
        elapsed = time.monotonic() - self._started_at
        if outcome.cache_hit:
            self.cache_status = "缓存命中（跳过重新分析）"
        elif config.cache_enabled and self.use_cache:
            self.cache_status = "未命中（结果已缓存）"
        else:
            self.cache_status = "缓存已禁用"
        self.analysis_in_progress = False
        self.angr_result = None
        self.angr_running = False
        result = outcome.result
        logs = [*outcome.logs, *result.logs]
        self.last_logs = list(logs)
        self.logs = list(logs)
        self.logs.append(f"[result] 静态分析完成，用时 {elapsed:.2f}s；缓存状态：{self.cache_status}")
        initial_func = self._initial_function(result)
        self.selected_path_id = result.paths[0].id if result.paths else None
        self.selected_function_id = initial_func.id if initial_func is not None else None
        self.current_cfg = None
        self.current_insns = []
        self._cache_details(result)
        if initial_func is not None:
            self.select_function(initial_func.id, address=None)
        if self.selected_path_id is not None:
            path = result.path_by_id(self.selected_path_id)
            self.path_preview = path_preview_text(path, result)
            self.path_detail = full_detail_text(path, result)
        else:
            self.path_preview = path_preview_text(None, result)
            self.path_detail = full_detail_text(None, result)
        if bool(config.angr_enabled):
            from .taint.angr_enhance import UNAVAILABLE_MESSAGE

            if not self.angr_available:
                self.logs.append(f"[warn] {UNAVAILABLE_MESSAGE}（已请求 angr 增强；静态传播结果已完成）")
                self.feedback = UNAVAILABLE_MESSAGE
            else:
                self.feedback = "angr 增强已请求（由界面启动可选任务）"
        else:
            self.feedback = f"分析完成：{len(result.sources)} 个输入源，{len(result.paths)} 条路径"

    def _cache_details(self, result: AnalysisResult) -> None:
        self.source_preview_cache = {
            src.id: source_detail_text(src, result) for src in result.sources
        }
        self.sink_preview_cache = {
            sink.id: sink_detail_text(sink, result) for sink in result.sinks
        }
        self.function_preview_cache = {
            func.id: function_detail_text(func) for func in result.functions
        }

    def _initial_function(self, result: AnalysisResult) -> FunctionInfo | None:
        for name in ("main", "_main"):
            func = next((f for f in result.functions if f.name == name), None)
            if func is not None:
                return func
        for func in result.functions:
            if func.has_source:
                return func
        return result.functions[0] if result.functions else None

    # ------------------------------------------------------------- angr flow
    def start_angr(self, config: AppConfig, cancel_event: threading.Event, log_cb=None):
        from .taint.angr_enhance import run_angr_enhancement

        if self.static_result is None or not self.angr_available:
            return None
        self.angr_cancel_event = cancel_event
        self.angr_running = True
        self.angr_result = None
        self.feedback = "angr 符号执行增强运行中（可点击“中止 angr”）；静态结果已可用"
        self.logs.append(
            f"[angr] 开始可选增强：timeout={config.angr_timeout:g}s, max_steps={config.angr_max_steps}, "
            f"max_states={config.angr_max_states}, max_paths={config.angr_max_paths}"
        )
        return run_angr_enhancement(
            self.binary_path, self.static_result, config,
            cancel_event=cancel_event, log_cb=log_cb,
        )

    def finish_angr(self, angr_result: Any, static_result: AnalysisResult | None = None) -> None:
        from .taint.angr_enhance import UNAVAILABLE_MESSAGE, merge_angr_result

        self.angr_running = False
        self.angr_result = angr_result
        base = static_result or self.static_result
        if base is None:
            return
        for line in angr_result.logs:
            if line not in self.logs[-len(angr_result.logs):] if angr_result.logs else True:
                self.logs.append(line)
        if angr_result.paths or angr_result.extra_sources:
            combined = merge_angr_result(base, angr_result)
            self.result = combined
            self._cache_details(combined)
            new_path = combined.paths[-len(angr_result.paths)].id if angr_result.paths else self.selected_path_id
            if angr_result.paths and new_path is not None:
                self.selected_path_id = new_path
                self.refresh_path_views()
            else:
                if not combined.path_by_id(self.selected_path_id or ""):
                    self.selected_path_id = None
                self.refresh_path_views()
        if angr_result.status == "ok":
            self.feedback = angr_result.message
        elif angr_result.status == "unavailable":
            self.feedback = UNAVAILABLE_MESSAGE
        elif angr_result.status == "cancelled":
            self.feedback = "angr 已中止；静态结果不受影响"
        elif angr_result.status == "timeout":
            self.feedback = "angr 超时中止；静态结果不受影响"
        else:
            self.feedback = angr_result.message

    def abort_angr(self) -> None:
        if self.angr_running and self.angr_cancel_event is not None:
            self.angr_cancel_event.set()
            self.logs.append("[angr] 用户请求中止 angr 探索…")
            self.feedback = "已请求中止 angr；静态传播结果不受影响"
        else:
            self.feedback = "当前没有正在运行的 angr 任务"

    # -------------------------------------------------------------- selection
    def select_function(self, function_id: str, address: int | None = None) -> None:
        if self.result is None or self.outcome is None:
            return
        func = self.result.function_by_id(function_id)
        if func is None:
            return
        try:
            cfg, insns = build_function_cfg(self.outcome.loaded, self.outcome.disasm, func)
        except Exception as exc:
            self.logs.append(f"[warn] 构建 {func.name} 的 CFG/反汇编失败: {exc}")
            return
        self.selected_function_id = func.id
        self.current_cfg = cfg
        self.current_insns = insns
        self.selected_address = address if address is not None else func.address
        self.disasm_filter = ""
        self._rebuild_disasm(jump_address=address, filter_text="")
        self._update_cfg()
        self.selected_address = address if address is not None else (self.selected_address or func.address)

    def select_path(self, path_id: str) -> bool:
        if self.result is None:
            return False
        path = self.result.path_by_id(path_id)
        if path is None:
            return False
        self.selected_path_id = path_id
        self.path_preview = path_preview_text(path, self.result)
        self.path_detail = full_detail_text(path, self.result)
        self.refresh_path_views()
        self.feedback = f"已选中 {path.id}（{path.confidence}，{len(path.steps)} 步）"
        return True

    def refresh_path_views(self) -> None:
        if self.result is None:
            return
        path = self.result.path_by_id(self.selected_path_id) if self.selected_path_id else None
        self._rebuild_disasm(filter_text=self.disasm_filter)
        if self.current_cfg is not None and self.selected_function_id is not None:
            self._update_cfg()
        self.path_preview = path_preview_text(path, self.result)
        self.path_detail = full_detail_text(path, self.result)

    def navigate_to(self, address: int, function_id: str | None = None, label: str = "") -> bool:
        if self.result is None or self.outcome is None:
            return False
        func = self.result.function_by_id(function_id) if function_id else None
        if func is None or not (func.address <= address < func.address + max(func.size, 1)):
            func = function_for_address(self.result.functions, address) or func
        if func is None:
            self.feedback = f"无法定位地址 0x{address:x} 到函数"
            return False
        self.select_function(func.id, address=address)
        self.feedback = label or f"已定位到 0x{address:x}"
        return True

    # --------------------------------------------------------------- disasm
    def _notes_for(self, func: FunctionInfo, insns: list, selected_path: TaintPath | None):
        from collections import defaultdict

        notes: dict[int, list[str]] = defaultdict(list)
        kinds: dict[int, str] = {}
        result = self.result
        if result is None:
            return notes, kinds
        expected = {i.address for i in insns}
        for src in result.sources:
            if src.function == func.id and src.address in expected:
                notes[src.address].append(f"SRC {src.id} [{src.kind}] {src.call_expr}")
                kinds[src.address] = "source"
        for sink in result.sinks:
            if sink.function == func.id and sink.address in expected:
                notes[sink.address].append(f"SINK {sink.id} [{sink.kind}] {sink.tainted_operand}")
                kinds[sink.address] = "sink"
        if selected_path is not None:
            for step in selected_path.steps:
                if step.address in expected:
                    notes[step.address].append(f"PATH {selected_path.id}: {step.effect}")
                    kinds.setdefault(step.address, "path")
        else:
            for path in result.paths:
                for step in path.steps:
                    if step.address in expected:
                        item = f"{path.id}: {step.effect}"
                        if item not in notes[step.address]:
                            notes[step.address].append(item)
                        kinds.setdefault(step.address, "path")
        return notes, kinds

    def _rebuild_disasm(self, jump_address: int | None = None, filter_text: str | None = None) -> None:
        func = self.result.function_by_id(self.selected_function_id) if self.result and self.selected_function_id else None
        result = self.result
        if func is None or result is None:
            self.disasm_title = "未选择函数"
            self.disasm_lines = []
            return
        if filter_text is not None:
            self.disasm_filter = filter_text.strip()
        selected_path = result.path_by_id(self.selected_path_id) if self.selected_path_id else None
        notes, kinds = self._notes_for(func, self.current_insns, selected_path)
        self.disasm_note_map = notes
        shown = self.current_insns
        filter_active = bool(self.disasm_filter and not jump_address)
        if filter_active:
            needle = self.disasm_filter.lower()
            shown = [
                i for i in self.current_insns
                if needle in i.mnemonic.lower() or needle in i.op_str.lower() or needle in i.text.lower()
                or any(needle in n.lower() for n in notes.get(i.address, []))
            ]
        lines: list[str] = []
        for insn in shown:
            kind = kinds.get(insn.address)
            mark = {"source": "SRC", "sink": "SNK", "path": "PATH"}.get(kind or "", "    ")
            ann = " │ ".join("◆ " + note for note in notes.get(insn.address, []))
            lines.append(
                f"{mark} {insn.address:#08x}  {insn.raw.hex():<16}  {insn.mnemonic:<7} {insn.op_str:<24} {ann}".rstrip()
            )
        self.disasm_lines = lines
        title = f"{func.name} @ {func.address:#x}  大小 0x{func.size:x}  指令 {len(self.current_insns)}  边界置信 {func.confidence}"
        if selected_path is not None:
            title += f"  高亮路径 {selected_path.id}"
        if filter_active:
            title += f"  筛选: '{self.disasm_filter}' -> {len(shown)} 条"
        elif jump_address is not None:
            title += f"  已定位 {jump_address:#x}"
        self.disasm_title = title

    def search_disasm(self, raw: str) -> None:
        text = raw.strip()
        if not text:
            self.disasm_filter = ""
            self._rebuild_disasm()
            return
        address = None
        try:
            address = int(text, 0)
        except ValueError:
            try:
                address = int(text, 16)
            except ValueError:
                address = None
        func = self.result.function_by_id(self.selected_function_id) if self.result and self.selected_function_id else None
        if address is not None and func is not None:
            if any(i.address == address for i in self.current_insns):
                self.disasm_filter = ""
                self.selected_address = address
                self._rebuild_disasm(jump_address=address)
                self.feedback = f"已跳转到 0x{address:x}"
                return
        self.disasm_filter = text
        self._rebuild_disasm()
        if not self.disasm_lines:
            self.feedback = f"当前函数中没有匹配 '{text}' 的指令"

    def clear_disasm_search(self) -> None:
        self.disasm_filter = ""
        self._rebuild_disasm()
        self.feedback = "已清除搜索筛选"

    def _update_cfg(self) -> None:
        result = self.result
        func = result.function_by_id(self.selected_function_id) if result and self.selected_function_id else None
        cfg = self.current_cfg
        if result is None or func is None or cfg is None:
            self.cfg_title = "CFG"
            self.cfg_lines = ["尚未加载 CFG"]
            return
        path = result.path_by_id(self.selected_path_id) if self.selected_path_id else None
        hot: set[int] = set()
        if path is not None:
            for step in path.steps:
                block = cfg.block_at(step.address)
                if block is not None:
                    hot.add(block.id)
        reachable = cfg.reachable_blocks()
        lines = [f"{func.name} @ {func.address:#x}  {len(cfg.blocks)} blocks / {len(reachable)} reachable"]
        for block in reachable:
            is_hot = block.id in hot
            prefix = "★ " if is_hot and path is not None else "  "
            line = f"{prefix}B{block.id} 0x{block.start:x}..0x{block.end:x}  {len(block.insns)} insn"
            if block.terminator is not None:
                line += f"  end: {block.terminator.text}"
            if is_hot and path is not None:
                line += f"  [{path.id}]"
            lines.append(line)
            for edge in block.edges:
                if edge.target is not None:
                    idx = cfg.block_index(edge.target)
                    target = f"0x{edge.target:x} B{idx}" if idx is not None else f"0x{edge.target:x}"
                else:
                    target = "-"
                text = f"      ↳ {edge.kind} -> {target}"
                if edge.label:
                    text += f"   [{edge.label}]"
                lines.append(text)
            for call in block.calls:
                lines.append(
                    f"      call -> {call.get('name') or 'indirect'} @ 0x{call['address']:x}  [{call.get('kind')}]"
                )
        self.cfg_title = (
            f"CFG {func.name}  {len(reachable)} reachable blocks  "
            + ("★ = 当前路径经过" if path is not None else "未选择路径：显示全部 CFG")
        )
        if path is not None:
            lines.append(f"选中路径 {path.id} 经过 {len(path.branch_summary)} 个条件分支：")
            if path.branch_summary:
                lines.extend("  • " + b for b in path.branch_summary[:8])
            else:
                lines.append("  （未经过条件分支）")
            hot_list = [f"B{b.id}@0x{b.start:x}" for b in reachable if b.id in hot]
            if hot_list:
                lines.append("路径热点: " + " → ".join(hot_list))
        else:
            lines.append("未选择传播路径；CFG 仅展示控制流边与调用。")
        self.cfg_lines = lines

    # ------------------------------------------------------------- list rows
    def source_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        rows = []
        for src in self.result.sources:
            label = " · ".join([
                src.kind, f"{src.address:#x}", src.target_buffer, src.confidence,
                function_name(self.result, src.function).split("@")[0],
                "?" if src.buffer_size is None else f"0x{src.buffer_size:x}", src.id,
            ])
            rows.append((src.id, label))
        return rows

    def function_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        return [
            (
                func.id,
                f"{func.address:#x} · {func.name} · src={'Y' if func.has_source else '-'} · "
                f"sink={'Y' if func.has_sink else '-'} · {func.confidence} · {func.instructions} insn",
            )
            for func in self.result.functions
        ]

    def sink_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        rows = []
        for sink in self.result.sinks:
            label = " · ".join([
                sink.kind, function_name(self.result, sink.function).split("@")[0],
                f"{sink.address:#x}", sink.confidence, sink.tainted_operand,
                "?" if sink.offset_from_source is None else f"0x{sink.offset_from_source:x}",
                sink.instruction, sink.id,
            ])
            rows.append((sink.id, label))
        return rows

    def path_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        rows = []
        for path in self.result.paths:
            src = self.result.source_by_id(path.source)
            sink = self.result.sink_by_id(path.sink)
            mode = "angr" if path.source_module == "angr" else "静态"
            label = " · ".join([
                path.id, mode, src.id if src else path.source, sink.id if sink else path.sink,
                fmt_offset(path.offset).split(" ")[0], path.confidence, " → ".join(path.function_chain),
            ])
            rows.append((path.id, label))
        return rows

    def source_row_detail(self, source_id: str) -> str:
        self.source_detail = self.source_preview_cache.get(
            source_id, source_detail_text(
                self.result.source_by_id(source_id) if self.result else None, self.result
            )
        )
        return self.source_detail

    def sink_row_detail(self, sink_id: str) -> str:
        self.sink_detail = self.sink_preview_cache.get(
            sink_id, sink_detail_text(
                self.result.sink_by_id(sink_id) if self.result else None, self.result
            )
        )
        return self.sink_detail

    def function_row_detail(self, function_id: str) -> str:
        self.function_detail = self.function_preview_cache.get(function_id, function_detail_text(None))
        return self.function_detail

    # --------------------------------------------------------------- chrome
    def mode_label(self) -> str:
        if self.analysis_in_progress:
            return "静态传播分析中…"
        if self.angr_running:
            return "静态传播 + angr 探索中…"
        if self.angr_available:
            if self.config.angr_enabled and self.angr_result is not None:
                if self.angr_result.paths:
                    return f"静态传播 + angr 增强（{len(self.angr_result.paths)} 条 angr 结果）"
                if self.angr_result.status in ("cancelled", "timeout"):
                    return f"静态传播（angr {self.angr_result.status}）"
                return "静态传播 + angr 已运行（无可达结果）"
            if self.config.angr_enabled:
                return "静态传播 + angr 增强（待运行/未启用）"
            return "静态传播"
        if self.config.angr_enabled:
            return "静态传播（angr 不可用）"
        return "静态传播"

    def angr_status_label(self) -> str:
        if self.angr_running:
            return "探索中"
        if not self.angr_available:
            return "不可用（仅静态传播）"
        if self.angr_result is not None:
            return f"{self.angr_result.status}（{len(self.angr_result.paths)} 条）"
        if self.config.angr_enabled:
            return "已勾选，待运行"
        return "可用（未启用）"

    @staticmethod
    def _shorten(text: str, limit: int) -> str:
        if len(text) <= limit:
            return text
        if limit <= 8:
            return text[:limit]
        return text[: limit // 2 - 1] + "…" + text[-(limit // 2):]

    def topbar_text(self) -> str:
        if self.result is None:
            return (
                f"taint-tui  文件: {self.binary_path}  │  模式: {self.mode_label()}  │  缓存: {self.cache_status}\n"
                "taint-tui 静态可控性分析器：不执行目标二进制、不启动进程、不生成 exploit；仅限授权分析。"
            )
        info = self.result.binary
        pie = "?" if info.is_pie is None else ("是" if info.is_pie else "否")
        entry = "?" if info.entry_point is None else f"0x{info.entry_point:x}"
        protections = " / ".join(info.protections) if info.protections else "未识别"
        packer = any("检测到加壳/SMC 特征" in w for w in self.result.warnings)
        lines = [
            f"taint-tui  文件: {self._shorten(info.path, 64)}  [{info.file_type.upper()} · {info.arch} · "
            f"{info.bits}-bit {info.endianness}]  PIE: {pie}  入口: {entry}",
            f"保护: {self._shorten(protections, 70)}  缓存: {self.cache_status}  加壳/SMC: "
            + ("检测到特征（分析可能失效）" if packer else "未发现明显特征")
            + f"  sha256: {info.sha256[:12]}…",
            f"统计: 输入源 {len(self.result.sources)}  │  Sink {len(self.result.sinks)}  │  "
            f"路径 {len(self.result.paths)}  │  函数 {len(self.result.functions)}  │  模式: {self.mode_label()}"
            f"  │  angr: {self.angr_status_label()}",
        ]
        return "\n".join(lines)

    def status_text(self) -> str:
        if self.result is None:
            return f"状态: {self.feedback}"
        func = self.result.function_by_id(self.selected_function_id) if self.selected_function_id else None
        addr = f"0x{self.selected_address:x}" if self.selected_address is not None else "-"
        selected = ""
        if self.selected_path_id:
            path = self.result.path_by_id(self.selected_path_id)
            selected = f"  │  选中: {self.selected_path_id}" + (f" [{path.source_module}]" if path else "")
        return (
            f"函数: {(f'{func.name}@{func.address:x}' if func else '-')}  │  地址: {addr}  │  "
            f"源/Sink/路径: {len(self.result.sources)}/{len(self.result.sinks)}/{len(self.result.paths)}  │  "
            f"angr: {self.angr_status_label()}{selected}  │  反馈: {self._shorten(self.feedback, 96)}"
        )


def collect_config(
    base: AppConfig,
    *,
    depth: str,
    paths: str,
    rounds: str,
    angr_enabled: bool,
    angr_available: bool,
    angr_timeout: str,
    angr_steps: str,
    angr_states: str,
) -> tuple[AppConfig, bool]:
    def as_int(raw: str, default: int, minimum: int, maximum: int) -> int:
        try:
            value = int(raw.strip())
        except ValueError:
            value = default
        return max(minimum, min(maximum, value))

    def as_float(raw: str, default: float, minimum: float, maximum: float) -> float:
        try:
            value = float(raw.strip())
        except ValueError:
            value = default
        return max(minimum, min(maximum, value))

    enabled = bool(angr_enabled) and angr_available
    cfg = replace(
        base,
        max_propagation_depth=as_int(depth, base.max_propagation_depth, 4, 4096),
        max_paths=as_int(paths, base.max_paths, 1, 100000),
        max_rounds=as_int(rounds, base.max_rounds, 1, 32),
        angr_enabled=enabled,
        angr_timeout=as_float(angr_timeout, base.angr_timeout, 1.0, 3600.0),
        angr_max_steps=as_int(angr_steps, base.angr_max_steps, 1, 10_000_000),
        angr_max_states=as_int(angr_states, base.angr_max_states, 1, 4096),
    )
    return cfg, enabled
