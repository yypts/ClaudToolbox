"""UI-independent workbench controller and text formatters for algotrace-tui.

All state transitions, analysis orchestration, selection handling and
plain-text rendering live here so the CustomTkinter GUI stays a thin view and
the logic can be tested headlessly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .core.analysis import Analyzer
from .core.constants import table_values
from .core.config import AppConfig
from .core.model import (
    AnalysisResult,
    ComparePoint,
    ConstantTable,
    InputPoint,
    TransformChain,
    TransformStep,
)
from .core.rules import Rules


def truncate(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    return value[: max(0, width - 1)] + "…"


def hexdump(data: bytes, base: int = 0, width: int = 16, max_bytes: int | None = None) -> str:
    chunk = data if max_bytes is None else data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(chunk), width):
        row = chunk[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in row)
        hex_part = hex_part.ljust(width * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{base + offset:08x}  {hex_part}  |{ascii_part}|")
    if max_bytes is not None and len(data) > max_bytes:
        lines.append(f"... 已截断，共 {len(data)} 字节")
    if not lines:
        lines.append("(空表)")
    return "\n".join(lines)


def _display(value: int, alphabet: bool) -> str:
    if alphabet and 32 <= value < 127:
        return f"'{chr(value)}'"
    return f"0x{value:02x}"


def _best_baseline(table: ConstantTable, rules: Rules | None) -> tuple[str, bytes, list[int]] | None:
    if rules is None or not table.values:
        return None
    best: tuple[str, bytes, list[int]] | None = None
    for rule in rules.table_rules():
        if not rule.get("allow_modified", False):
            continue
        try:
            base = table_values(rule)
        except Exception:
            continue
        if len(base) != len(table.values):
            continue
        diffs = [i for i, (a, b) in enumerate(zip(base, table.values)) if a != b]
        if not diffs:
            continue
        if best is None or len(diffs) < len(best[2]):
            best = (str(rule.get("label", rule.get("id"))), base, diffs)
    return best


def render_constant_view(table: ConstantTable, rules: Rules | None = None) -> str:
    lines: list[str] = []
    lines.append(f"{table.id} · {table.kind} · @ 0x{table.address:x} · {table.size} 字节 · 端序={table.endianness}")
    lines.append(f"函数/符号: {table.function} · 匹配={table.matched_algorithm or 'custom/unknown'} · 置信度={table.confidence}")
    if table.diff_from_standard:
        lines.append(f"差异摘要: {table.diff_from_standard}")
    else:
        lines.append("差异摘要: 与匹配标准表无差异" if table.matched_algorithm else "差异摘要: 未匹配标准表")
    lines.append("")
    if table.diff_from_standard:
        best = _best_baseline(table, rules)
        lines.append("标准 vs 实际差异对比（前 16 处）")
        if best is not None:
            label, base, diffs = best
            alphabet = len(base) == 64 and all(32 <= b < 127 for b in base)
            lines.append(f"基准: {label} · 差异 {len(diffs)} 处")
            lines.append(f"{'偏移':<8}{'标准':<10}{'实际':<10}")
            for idx in diffs[:16]:
                lines.append(f"0x{idx:04x}  {_display(base[idx], alphabet):<10}{_display(table.values[idx], alphabet):<10}")
            if len(diffs) > 16:
                lines.append(f"... 其余 {len(diffs) - 16} 处省略")
        else:
            lines.append(table.diff_from_standard)
        lines.append("")
    lines.append(f"十六进制 + ASCII 预览（{len(table.values)} 字节，完整）")
    lines.append(hexdump(table.values, base=0, width=16))
    return "\n".join(lines)


def constant_view_header(table: ConstantTable) -> str:
    text = (
        f"{table.id}  {table.kind}  @ 0x{table.address:x} · {table.size} B · "
        f"匹配 {table.matched_algorithm or 'custom'} · {table.confidence}"
    )
    if table.diff_from_standard:
        text += f" · 变体差异 {table.diff_from_standard.count('；[')} 处"
    return text


def _short(text: str, width: int = 58) -> str:
    text = text.replace("\n", " ")
    return text if len(text) <= width else text[: width - 1] + "…"


class WorkbenchController:
    """State + formatting behind the algotrace workbench."""

    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        analyzer: Analyzer | None = None,
        config: AppConfig | None = None,
    ) -> None:
        self.analyzer = analyzer or Analyzer(config=config)
        self.rules = self.analyzer.rules
        self.binary_path = str(binary_path) if binary_path else ""
        self.result: AnalysisResult | None = None
        self.view = None
        self.selected_chain_id: str | None = None
        self.selected_step_id: str | None = None
        self.selected_input_id: str | None = None
        self.selected_compare_id: str | None = None
        self.selected_table_id: str | None = None
        self.selected_algorithm: str | None = None
        self.feedback = "就绪"

    # ------------------------------------------------------------- analysis
    def analyze_path(self, path: str, *, force: bool = False) -> bool:
        clean = str(path).strip().strip('"')
        if not clean:
            self.feedback = "请输入目标二进制路径"
            return False
        self.binary_path = clean
        self.feedback = "分析中…"
        try:
            result = self.analyzer.analyze(clean, force=force)
            if result.disassembly is None:
                self.analyzer.attach_disassembly(result, clean)
        except Exception as exc:
            self.result = None
            self.view = None
            self.feedback = f"分析失败: {exc}"
            return False
        self._load_result(result)
        return True

    def _load_result(self, result: AnalysisResult) -> None:
        self.result = result
        self.view = result.disassembly
        first_chain = result.chains[0] if result.chains else None
        self.selected_chain_id = first_chain.id if first_chain else None
        self.selected_step_id = first_chain.steps[0].id if first_chain and first_chain.steps else None
        self.selected_input_id = result.input_points[0].id if result.input_points else None
        self.selected_compare_id = result.compare_points[0].id if result.compare_points else None
        self.selected_table_id = result.constant_tables[0].id if result.constant_tables else None
        self.selected_algorithm = result.algorithms[0].name if result.algorithms else None
        if first_chain and first_chain.compare_point:
            self.selected_compare_id = first_chain.compare_point
        self.feedback = self.completion_feedback(result)

    def show_empty(self, message: str) -> None:
        self.result = None
        self.view = None
        self.selected_chain_id = None
        self.selected_step_id = None
        self.selected_input_id = None
        self.selected_compare_id = None
        self.selected_table_id = None
        self.selected_algorithm = None
        self.feedback = message

    @staticmethod
    def completion_feedback(result: AnalysisResult) -> str:
        if result.cache_hit:
            return "缓存命中：已跳过重新解析；详情见日志"
        chain = result.chains[0] if result.chains else None
        if chain is not None:
            alg = chain.detected_algorithm or "multi_stage"
            return f"分析完成 · 链 {chain.id} · 算法 {alg} · {len(chain.steps)} 步"
        if result.input_points and not result.compare_points:
            return "分析完成：识别到输入点但未识别到比较点"
        return "分析完成：未识别到完整变换链（详见日志/限制）"

    # ------------------------------------------------------------ selection
    def current_chain(self) -> TransformChain | None:
        if self.result is None:
            return None
        return self.result.chain_by_id(self.selected_chain_id)

    def current_step(self) -> TransformStep | None:
        chain = self.current_chain()
        if chain is None:
            return None
        for step in chain.steps:
            if step.id == self.selected_step_id:
                return step
        return None

    def select_chain(self, chain_id: str, *, step_id: str | None = None) -> bool:
        if self.result is None:
            return False
        chain = self.result.chain_by_id(chain_id)
        if chain is None:
            return False
        self.selected_chain_id = chain.id
        if step_id is not None:
            self.selected_step_id = step_id
        elif self.selected_step_id and not any(s.id == self.selected_step_id for s in chain.steps):
            self.selected_step_id = chain.steps[0].id if chain.steps else None
        else:
            if chain.steps and self.selected_step_id is None:
                self.selected_step_id = chain.steps[0].id if chain.steps else None
        self.feedback = f"选择变换链 {chain_id} · {chain.detected_algorithm or 'multi_stage'} · {len(chain.steps)} 步"
        return True

    def select_step(self, step_id: str) -> bool:
        if self.result is None:
            return False
        for chain in self.result.chains:
            for step in chain.steps:
                if step.id == step_id:
                    self.selected_chain_id = chain.id
                    self.selected_step_id = step.id
                    self.feedback = f"已选择步骤 {step.order} · {step.kind} @ 0x{step.address:x}"
                    return True
        return False

    def select_input_point(self, point_id: str) -> bool:
        if self.result is None:
            return False
        point = self.result.input_by_id(point_id)
        if point is None:
            return False
        self.selected_input_id = point.id
        chain = next((c for c in self.result.chains if c.input_point == point.id), None)
        if chain is not None and chain.id != self.selected_chain_id:
            self.select_chain(chain.id)
            self.selected_step_id = chain.steps[0].id if chain.steps else None
        self.feedback = f"输入点 {point.id} · {point.kind} @ 0x{point.address:x} · {point.target_buffer}"
        return True

    def select_compare_point(self, point_id: str) -> bool:
        if self.result is None:
            return False
        point = self.result.compare_by_id(point_id)
        if point is None:
            return False
        self.selected_compare_id = point.id
        chain = next((c for c in self.result.chains if c.compare_point == point.id), None)
        if chain is not None and chain.id != self.selected_chain_id:
            self.select_chain(chain.id)
        suffix = " · 目标已提取" if point.target_literal else " · 目标未提取"
        self.feedback = f"比较点 {point.id} · {point.kind} @ 0x{point.address:x}{suffix}"
        return True

    def select_table(self, table_id: str) -> bool:
        if self.result is None:
            return False
        table = self.result.table_by_id(table_id)
        if table is None:
            return False
        self.selected_table_id = table.id
        self.feedback = f"常量表 {table.id} · {table.kind} @ 0x{table.address:x} · {table.size} 字节"
        return True

    def select_algorithm(self, name: str) -> bool:
        if self.result is None:
            return False
        self.selected_algorithm = name
        chain = next((c for c in self.result.chains if c.detected_algorithm == name or c.name == name), None)
        if chain is not None:
            self.select_chain(chain.id)
            if chain.steps:
                self.selected_step_id = chain.steps[0].id
            self.feedback = f"算法指纹 {name} · 已定位相关链"
            return True
        self.feedback = f"算法指纹 {name}"
        return False

    # -------------------------------------------------------- view formatters
    def metadata_text(self) -> str:
        result = self.result
        if result is None or result.binary is None:
            return "未加载目标"
        binary = result.binary
        chain = self.current_chain()
        alg = chain.detected_algorithm if chain else (result.algorithms[0].name if result.algorithms else None)
        text = (
            f"目标 {Path(binary.path).name}  {binary.file_type}/{binary.arch}/{binary.bits}-bit  "
            f"输入 {len(result.input_points)} · 比较 {len(result.compare_points)} · "
            f"变换链 {len(result.chains)} · 常量表 {len(result.constant_tables)}"
            f"   算法 {alg or '未识别标准算法'}"
        )
        if alg:
            if chain and chain.algorithm_variant:
                text += f"/{chain.algorithm_variant}"
            if chain:
                text += f" · 可逆={chain.is_invertible}"
        if binary.protections:
            text += "   [" + ", ".join(binary.protections) + "]"
        return text

    def algorithm_label(self) -> str:
        result = self.result
        if result is None:
            return "算法: —"
        chain = self.current_chain()
        alg = chain.detected_algorithm if chain else (result.algorithms[0].name if result.algorithms else None)
        if not alg:
            return "算法: 未识别"
        text = f"算法: {alg}"
        if chain and chain.algorithm_variant:
            text += f"/{chain.algorithm_variant}"
        return text

    def top_placeholder_text(self) -> str:
        if self.result is None:
            if self.feedback and self.feedback != "就绪":
                return self.feedback
            return "未加载目标 · 输入二进制路径后按 Enter 或点击“分析”"
        return self.metadata_text()

    def status_text(self) -> str:
        result = self.result
        chain = self.current_chain()
        step = self.current_step()
        function = "—"
        if self.view is not None:
            address = None
            if step is not None:
                address = step.address
            elif self.selected_compare_id and result is not None:
                cp = result.compare_by_id(self.selected_compare_id)
                address = cp.address if cp else None
            elif self.selected_input_id and result is not None:
                ip = result.input_by_id(self.selected_input_id)
                address = ip.address if ip else None
            if address is not None:
                entry = self.view.function_at(address)
                function = entry.name if entry else "?"
        alg = chain.detected_algorithm if chain else (result.algorithms[0].name if result and result.algorithms else "未识别")
        if chain and chain.algorithm_variant:
            alg = f"{alg}/{chain.algorithm_variant}"
        step_text = f"{step.order} {step.kind} @ 0x{step.address:x}" if step is not None else "—"
        cache = "命中" if result and result.cache_hit else ("未命中" if result else "—")
        return (
            f"函数 {function}  │ 步骤 {step_text}  │ 链 {len(result.chains) if result else 0}  │ "
            f"算法 {alg or '未识别'}  │ 缓存 {cache}  │ {self.feedback}"
        )

    # ----------------------------------------------------------- table rows
    def input_rows(self) -> list[tuple[str, list[str]]]:
        if self.result is None:
            return []
        rows = []
        for point in self.result.input_points:
            size = f"{point.buffer_size}" if point.buffer_size else "?"
            label = " · ".join([
                point.id, point.kind, point.function, f"0x{point.address:x}",
                point.target_buffer, size, point.confidence,
            ])
            rows.append((point.id, [label]))
        return rows

    def input_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        return [
            (
                point.id,
                " · ".join([
                    point.id, point.kind, point.function, f"0x{point.address:x}",
                    point.target_buffer, f"{point.buffer_size}" if point.buffer_size else "?",
                    point.confidence,
                ]),
            )
            for point in self.result.input_points
        ]

    def compare_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        labels = []
        for point in self.result.compare_points:
            if point.target_literal:
                n = len(point.target_literal) // 2
                preview = truncate(point.target_literal, 20) + f" ({n}B)"
            else:
                preview = "运行时生成/未提取"
            labels.append((
                point.id,
                " · ".join([
                    point.id, point.kind, point.function, f"0x{point.address:x}",
                    preview, point.confidence,
                ]),
            ))
        return labels

    def const_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        labels = []
        for item in self.result.constant_tables:
            match = item.matched_algorithm or "custom/unknown"
            diff_text = truncate(item.diff_from_standard, 28) if item.diff_from_standard else f"无差异 ({item.confidence})"
            labels.append((
                item.id,
                " · ".join([item.id, item.kind, f"0x{item.address:x}", str(item.size), match, diff_text]),
            ))
        return labels

    def algorithm_labels(self) -> list[tuple[str, str]]:
        if self.result is None:
            return []
        return [
            (
                match.name,
                " · ".join([
                    match.name, match.variant or "—", match.function,
                    match.confidence, match.is_invertible,
                ]),
            )
            for match in self.result.algorithms
        ]

    def chain_items(self) -> list[tuple[str, str, str, str]]:
        """Flat list of tree rows: (kind, chain_id, item_id, label)."""
        if self.result is None:
            return []
        rows: list[tuple[str, str, str, str]] = []
        if not self.result.chains:
            rows.append(("empty", "", "", "未识别到变换链（输入/比较点缺失或路径不可达）"))
            return rows
        for chain in self.result.chains:
            alg = chain.detected_algorithm or "multi_stage"
            variant = f"/{chain.algorithm_variant}" if chain.algorithm_variant else ""
            rows.append((
                "chain",
                chain.id,
                chain.id,
                f"{chain.id} [{alg}{variant}] 可逆={chain.is_invertible} · {len(chain.steps)} 步 · {chain.confidence}",
            ))
            point = self.result.input_by_id(chain.input_point)
            if point is not None:
                rows.append((
                    "input",
                    chain.id,
                    point.id,
                    f"  输入  {point.id} · {point.kind} · {point.function} @ 0x{point.address:x} · {point.target_buffer}",
                ))
            for step in chain.steps:
                rows.append((
                    "step",
                    chain.id,
                    step.id,
                    f"  步骤 {step.order} {step.kind} · {_short(step.operation)} · @ 0x{step.address:x} · {step.confidence}",
                ))
            compare = self.result.compare_by_id(chain.compare_point)
            if compare is not None:
                target = (
                    f"目标 {len(compare.target_literal) // 2}B"
                    if compare.target_literal
                    else "目标运行时生成"
                )
                rows.append((
                    "compare",
                    chain.id,
                    compare.id,
                    f"  比较  {compare.id} · {compare.kind} @ 0x{compare.address:x} · {target}",
                ))
        return rows

    # ------------------------------------------------------------ disasm
    def disasm_for_step(self, step: TransformStep) -> tuple[str, list[str]]:
        view = self.view
        if view is None:
            return "反汇编：尚未加载目标", []
        entry = view.function_at(step.address)
        if entry is None:
            entry = next((f for f in view.function_entries if f.name == step.operation), None)
        if entry is None:
            return f"步骤 @ 0x{step.address:x} 不在已识别函数范围内", []
        loop = step.loop_info or {}
        loop_start = loop.get("loop_start")
        loop_end = loop.get("loop_end")
        focus = step.address
        if loop_start is not None and loop_end is not None:
            lo, hi = int(loop_start), int(loop_end)
            transform_range = (lo, hi)
        else:
            transform_range = (step.address, step.address + 8)
            lo, hi = max(entry.start, step.address - 24), min(entry.end, step.address + 32)
        title = (
            f"函数 {entry.name} @ 0x{entry.start:x}–0x{entry.end:x} · 步骤 {step.order} {step.kind} "
            f"@ 0x{step.address:x}"
        )
        if loop_start is not None:
            title += f" · 循环 0x{loop_start:x}–0x{loop_end:x} (iters={loop.get('iterations')})"
        title += " · 高亮：变换区间 / 循环边界 / 常量加载"
        return self._format_disasm(view, entry, lo, hi, transform_range=transform_range, focus=focus, title=title)

    def disasm_for_compare(self, compare: ComparePoint) -> tuple[str, list[str]]:
        view = self.view
        if view is None:
            return "反汇编：尚未加载目标", []
        entry = view.function_at(compare.address)
        if entry is None:
            return f"比较点 @ 0x{compare.address:x} 不在函数范围内", []
        lo = max(entry.start, compare.address - 36)
        hi = min(entry.end, compare.address + 16)
        target = "已提取 " + str(len(compare.target_literal) // 2) + "B" if compare.target_literal else "运行时/未提取"
        title = (
            f"函数 {entry.name} @ 0x{entry.start:x}–0x{entry.end:x} · 比较 {compare.id} {compare.kind} "
            f"@ 0x{compare.address:x} · 目标={target}"
        )
        return self._format_disasm(view, entry, lo, hi, focus=compare.address, targets={compare.address}, title=title)

    def disasm_for_input(self, point: InputPoint) -> tuple[str, list[str]]:
        view = self.view
        if view is None:
            return "反汇编：尚未加载目标", []
        entry = view.function_at(point.address)
        if entry is None:
            return f"输入点 @ 0x{point.address:x} 不在函数范围内", []
        lo = max(entry.start, point.address - 18)
        hi = min(entry.end, point.address + 24)
        title = (
            f"函数 {entry.name} @ 0x{entry.start:x}–0x{entry.end:x} · 输入 {point.id} {point.kind} "
            f"@ 0x{point.address:x} · 目标缓冲区 {point.target_buffer}"
        )
        return self._format_disasm(view, entry, lo, hi, focus=point.address, targets={point.address}, title=title)

    def current_disasm(self) -> tuple[str, list[str]]:
        if self.view is None:
            return "反汇编：尚未加载目标", []
        step = self.current_step()
        if step is not None:
            return self.disasm_for_step(step)
        chain = self.current_chain()
        if chain is not None and self.result is not None:
            compare = self.result.compare_by_id(chain.compare_point)
            if compare is not None:
                return self.disasm_for_compare(compare)
        if self.result is not None and self.result.compare_points:
            return self.disasm_for_compare(self.result.compare_points[0])
        if self.result is not None and self.result.input_points:
            return self.disasm_for_input(self.result.input_points[0])
        return "反汇编：未识别到输入/比较/步骤", []

    def _format_disasm(
        self,
        view,
        entry,
        lo: int,
        hi: int,
        *,
        transform_range: tuple[int, int] | None = None,
        focus: int | None = None,
        targets: set[int] | None = None,
        title: str,
    ) -> tuple[str, list[str]]:
        insns = [i for i in view.instructions_in_range(entry.start, entry.end) if lo <= i.address <= hi]
        if len(insns) > 220:
            insns = insns[:220]
        info = f"{title} · 显示 {len(insns)} 条"
        if not insns:
            return info, ["（该范围无指令）"]
        jump_addresses = {i.address for i in insns if i.is_cond_jump}
        lines: list[str] = []
        for insn in insns:
            addr = insn.address
            is_boundary = False
            if transform_range is not None and transform_range[0] <= addr <= transform_range[1]:
                if insn.is_cond_jump or insn.is_jump or (addr in {transform_range[0], transform_range[1]}) or addr in jump_addresses:
                    is_boundary = True
            has_const = bool(insn.imm_values) or any(
                ref.absolute is not None and view.image.is_data_address(ref.absolute)
                for ref in insn.mem_refs
            )
            marker = "▶" if focus is not None and addr == focus else " "
            tag = ""
            if focus is not None and addr == focus:
                tag = " [focus]"
            elif targets and addr in targets:
                tag = " [target]"
            elif is_boundary:
                tag = " [boundary]"
            elif has_const:
                tag = " [const]"
            lines.append(f"{marker} 0x{addr:06x}  {insn.text}{tag}")
        return info, lines

    # ------------------------------------------------------------- codegen
    def code_panels(self) -> dict[str, dict[str, Any]]:
        result = self.result
        chain = self.current_chain()
        if result is None or chain is None:
            message = "# 尚未识别到变换链\n# 请查看日志/限制，或补充比较点信息。\n"
            return {
                direction: {"code": message, "summary": "无变换链", "enabled": False}
                for direction in ("forward", "inverse", "solve")
            }
        panels: dict[str, dict[str, Any]] = {}
        fwd = result.skeleton(chain.id, "forward")
        if fwd is not None:
            panels["forward"] = {"code": fwd.code, "summary": self.skeleton_summary(fwd), "enabled": True}
        else:
            panels["forward"] = {"code": "# 正变换骨架未生成\n", "summary": "未生成正变换骨架", "enabled": False}
        inv = result.skeleton(chain.id, "inverse")
        if inv is not None:
            panels["inverse"] = {"code": inv.code, "summary": self.skeleton_summary(inv), "enabled": True}
        else:
            lines = [
                "# 未生成逆运算骨架",
                f"# is_invertible = {chain.is_invertible}",
                "# 原因与限制：",
            ]
            for lim in chain.limitations:
                lines.append(f"# - {lim}")
            if not chain.limitations:
                lines.append("# - 逆运算不可用")
            panels["inverse"] = {
                "code": "\n".join(lines) + "\n",
                "summary": f"is_invertible={chain.is_invertible} · 不可逆，需字典/爆破/碰撞；未生成 inverse",
                "enabled": False,
            }
        sol = result.skeleton(chain.id, "solve")
        if sol is not None:
            panels["solve"] = {"code": sol.code, "summary": self.skeleton_summary(sol), "enabled": True}
        else:
            reason = "仅对 is_invertible=yes 且变换链 ≤ 2 步的单字节 XOR/ADD/SUB/ROTATE/PERMUTE 简单情形生成"
            lines = [
                "# 未生成简单情形解法骨架",
                f"# is_invertible = {chain.is_invertible} · steps = {len(chain.steps)}",
                f"# 条件：{reason}",
                "# 复杂/多轮/多 S-Box/大空间爆破情形请使用逆运算骨架，本工具不自动求解。",
            ]
            panels["solve"] = {
                "code": "\n".join(lines) + "\n",
                "summary": "不满足简单可解条件；未生成 solve_skeleton()",
                "enabled": False,
            }
        return panels

    @staticmethod
    def skeleton_summary(skeleton) -> str:
        placeholders = " ".join(skeleton.placeholders) if skeleton.placeholders else "无"
        return (
            f"{skeleton.id} · {skeleton.language} · 置信度 {skeleton.confidence} · 假设 {len(skeleton.assumptions)} 条 · "
            f"警告 {len(skeleton.warnings)} 条 · 占位符 {placeholders}"
        )

    def copy_feedback(self, direction: str, code: str, succeeded: bool) -> str:
        labels = {"forward": "正变换骨架", "inverse": "逆运算骨架", "solve": "解法骨架"}
        label = labels.get(direction, direction)
        if succeeded:
            self.feedback = f"已复制{label}（{len(code)} 字符）"
        else:
            self.feedback = f"复制失败：剪贴板不可用（{label}）"
        return self.feedback

    # ---------------------------------------------------------------- log
    def log_text(self) -> str:
        result = self.result
        chain = self.current_chain()
        if result is None:
            return "尚未加载分析结果\n"
        lines: list[str] = []
        lines.append("分析日志")
        if result.cache_hit:
            lines.append("缓存命中：本次跳过重新解析/指纹匹配；若需强制重算请按 F5")
        if result.binary:
            lines.append(f"目标: {result.binary.path}")
            lines.append(
                f"类型: {result.binary.file_type}/{result.binary.arch}/{result.binary.bits}-bit · "
                f"端序 {result.binary.endianness}"
            )
            lines.append("保护/属性: " + (", ".join(result.binary.protections) or "未检测到"))
            if result.binary.protections and any(
                p.startswith("Packed?") or "High-entropy" in p or "W+X" in p
                for p in result.binary.protections
            ):
                lines.append("警告: 检测到加壳/SMC 特征，静态分析可能失效；本工具不脱壳、不执行目标")
        lines.append("")
        for entry in result.logs:
            lines.append(f"[{entry.level.upper():7}] {entry.message}")
        if chain is not None:
            lines.append("")
            lines.append("当前变换链限制（limitations）")
            lines.append(
                f"{chain.id} · {chain.detected_algorithm or 'multi_stage'} · "
                f"is_invertible={chain.is_invertible} · confidence={chain.confidence}"
            )
            if chain.limitations:
                for item in chain.limitations:
                    lines.append(f"• {item}")
            else:
                lines.append("• 无额外限制记录（仍不保证完整还原）")
            lines.append("")
            lines.append("置信度说明：high=完整/强指纹匹配；medium=部分匹配或表/循环不确定；low=结构猜测/运行时变量/未解析步骤。")
            lines.append("工具边界：不执行目标、不自动求解 flag、不覆盖 VM/混淆/堆变换/复杂指针别名；生成的 Python 代码仅为文本骨架，不会被执行。")
        return "\n".join(lines) + "\n"

    # --------------------------------------------------------- const view
    def const_view(self) -> tuple[str, str]:
        if self.result is None or not self.selected_table_id:
            return "常量表视图：尚未加载目标", ""
        table = self.result.table_by_id(self.selected_table_id)
        if table is None:
            return "常量表视图：选择左侧“常量表”中的一行", ""
        return constant_view_header(table), render_constant_view(table, self.rules)
