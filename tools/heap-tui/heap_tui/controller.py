"""GUI-independent workbench controller.

Holds the modelled HeapState, the latest analysis result and selection state.
All operations are plain Python so they can be exercised without a display.
"""

from __future__ import annotations

from .analyzer.base import AttackPath
from .analyzer.registry import analyze_with_context, feasibility_counts, find_path
from .core import ops
from .core.consistency import ConsistencyIssue
from .core.model import HeapState, SimulatedAddress
from .core.version import SUPPORTED_VERSIONS
from .hexedit import parse_data, parse_size
from .presets import Preset, execute_steps, get_preset, load_layouts
from .sim_templates import add_missing_simulated, create_from_template, unique_sim_id

READY_FEEDBACK = "就绪：仅建模与推演，不执行任何真实内存操作（仅限授权测试）"


class HeapController:
    """State + operation entry points shared by the GUI."""

    def __init__(self, state: HeapState | None = None) -> None:
        self.state: HeapState = state or ops.new_state("2.31")
        self.paths: list[AttackPath] = []
        self.issues: list[ConsistencyIssue] = []
        self.selected_chunk_id: str | None = None
        self.selected_path_id: str | None = None
        self.selected_sim_id: str | None = None
        self.last_feedback: str = READY_FEEDBACK
        self._refreshing: bool = False
        self.presets: list[Preset] = load_layouts()
        self.refresh()

    # ---- refresh / status ------------------------------------------------
    def refresh(self) -> None:
        if self._refreshing:
            return
        self._refreshing = True
        try:
            self.paths, ctx = analyze_with_context(self.state)
            self.issues = ctx.issues
            self._ensure_selections()
        finally:
            self._refreshing = False

    def _ensure_selections(self) -> None:
        state = self.state
        if self.selected_chunk_id not in state.chunks:
            ordered = state.chunk_list_sorted()
            non_top = [c for c in ordered if c.id != state.top and c.id != "TOP"]
            self.selected_chunk_id = (non_top or ordered)[0].id if (non_top or ordered) else None
        sim_ids = [sim.id for sim in state.simulated_addresses]
        if self.selected_sim_id not in sim_ids:
            self.selected_sim_id = sim_ids[0] if sim_ids else None
        self.selected_sim_id = sim_ids[0] if self.selected_sim_id is None and sim_ids else self.selected_sim_id
        path_ids = [path.id for path in self.paths]
        if self.selected_path_id not in path_ids:
            self.selected_path_id = path_ids[0] if path_ids else None

    def feasibility_counts(self) -> dict[str, int]:
        return feasibility_counts(self.paths)

    def status_text(self) -> str:
        counts = self.feasibility_counts()
        user_chunks = sum(1 for cid in self.state.chunks if cid != self.state.top and cid != "TOP")
        return (
            f"glibc {self.state.glibc_version} | chunks {user_chunks}（不含 top） | "
            f"feasible {counts['feasible']} / partial {counts['partial']} / blocked {counts['blocked']} / "
            f"n/a {counts['not_applicable']} | 最近: {self.last_feedback}"
        )

    def selected_path(self) -> AttackPath | None:
        return find_path(self.paths, self.selected_path_id or "")

    def selected_sim(self) -> SimulatedAddress | None:
        return self.state.sim_by_id(self.selected_sim_id or "")

    def recompute(self) -> None:
        self.last_feedback = "已手动重算当前堆状态与分析（无外部调用）"
        self.refresh()

    # ---- operations ------------------------------------------------------
    def do_malloc(self, size_text: str) -> None:
        try:
            request = parse_size(size_text)
        except ValueError as exc:
            self.last_feedback = f"malloc 失败：{exc}"
            self.refresh()
            return
        result = ops.malloc(self.state, request)
        self.last_feedback = result.message
        if result.ok and result.chunk_id:
            self.selected_chunk_id = result.chunk_id
        self.refresh()

    def do_free(self, chunk_text: str) -> None:
        cid = chunk_text.strip()
        if not cid:
            self.last_feedback = "free 失败：请输入数字 chunk id（如 0）"
            self.refresh()
            return
        result = ops.free(self.state, cid)
        self.last_feedback = result.message
        self.refresh()

    def do_edit(self, chunk_text: str, data_text: str) -> None:
        cid = chunk_text.strip()
        if not cid:
            self.last_feedback = "edit 失败：请输入 chunk id"
            self.refresh()
            return
        text = data_text.strip()
        mode = "hex"
        low = text.lower()
        if low.startswith("hex:"):
            text = text[4:]
        elif low.startswith("ascii:"):
            mode, text = "ascii", text[6:]
        elif low.startswith("int:"):
            mode, text = "int", text[4:]
        try:
            data = parse_data(text, mode)
        except ValueError as exc:
            self.last_feedback = f"edit 失败：{exc}"
            self.refresh()
            return
        result = ops.edit_data(self.state, cid, data)
        self.last_feedback = result.message
        if result.ok:
            self.selected_chunk_id = cid
        self.refresh()

    def add_manual_chunk(self) -> None:
        result = ops.add_manual_chunk(self.state)
        self.last_feedback = result.message
        if result.ok and result.chunk_id:
            self.selected_chunk_id = result.chunk_id
        self.refresh()

    def change_version(self, version: str) -> None:
        if version == self.state.glibc_version:
            return
        if version not in SUPPORTED_VERSIONS:
            self.last_feedback = f"未知 glibc 版本：{version}"
            self.refresh()
            return
        result = ops.set_version(self.state, version)
        self.last_feedback = result.message
        self.refresh()

    def change_arch(self, arch: str) -> None:
        if arch == self.state.arch:
            return
        result = ops.set_arch(self.state, arch)
        self.last_feedback = result.message
        self.refresh()

    def set_safe_linking(self, enabled: bool) -> None:
        if bool(self.state.safe_linking) == bool(enabled):
            return
        result = ops.set_safe_linking(self.state, bool(enabled))
        self.last_feedback = result.message
        self.refresh()

    def set_tcache_ui(self, enabled: bool) -> None:
        if bool(self.state.tcache_enabled) == bool(enabled):
            return
        result = ops.set_tcache_enabled(self.state, bool(enabled))
        self.last_feedback = result.message
        self.refresh()

    def set_top_writable(self, value: bool) -> None:
        if bool(self.state.target_info.get("top_writable", True)) == bool(value):
            return
        self.state.target_info["top_writable"] = bool(value)
        self.last_feedback = f"top.size 可控 = {bool(value)}（House of Force 前提；不修改 top.size 数值）"
        self.refresh()

    def set_target(self, text: str) -> None:
        cleaned = (text or "").strip()
        if str(self.state.target_info.get("TARGET", "") or "") == cleaned:
            return
        self.state.target_info["TARGET"] = cleaned
        self.last_feedback = (
            f"target_info['TARGET'] = {cleaned or '(空)'}（占位符；模拟地址 target_write 优先于它）"
        )
        self.refresh()

    def apply_preset(self, preset_id: str) -> None:
        preset = get_preset(preset_id, self.presets)
        if preset is None:
            self.last_feedback = f"未知布局模板：{preset_id}"
            self.refresh()
            return
        results = execute_steps(self.state, preset.steps)
        ok = all(result.ok for result in results) and len(results) == len(preset.steps)
        details = "；".join(result.message for result in results)
        prefix = f"模板「{preset.name}」" + ("套用完成" if ok else "部分执行/被拦截")
        self.last_feedback = f"{prefix}：{details}"
        for result in reversed(results):
            if result.ok and result.chunk_id and result.chunk_id in self.state.chunks:
                self.selected_chunk_id = result.chunk_id
                break
        self.refresh()

    def select_chunk(self, chunk_id: str) -> None:
        if chunk_id == self.selected_chunk_id or chunk_id not in self.state.chunks:
            return
        self.selected_chunk_id = chunk_id
        self.refresh()

    def select_path(self, path_id: str) -> None:
        if find_path(self.paths, path_id) is None:
            return
        self.selected_path_id = path_id
        self.refresh()

    def select_sim(self, sim_id: str) -> None:
        if self.state.sim_by_id(sim_id) is None:
            return
        self.selected_sim_id = sim_id
        self.refresh()

    def update_chunk(self, chunk_id: str, fields: dict) -> None:
        result = ops.update_chunk(self.state, chunk_id, **fields)
        self.last_feedback = result.message
        if result.ok and result.chunk_id:
            self.selected_chunk_id = result.chunk_id
        self.refresh()

    def clear_tcache_key(self, chunk_id: str) -> None:
        result = ops.clear_tcache_key(self.state, chunk_id)
        self.last_feedback = result.message
        self.refresh()

    # ---- simulated addresses ---------------------------------------------
    def add_sim_blank(self) -> None:
        sid = unique_sim_id(self.state, "SIM_0")
        sim = SimulatedAddress(
            id=sid, addr="", region="other", size=8, content=b"", semantic="unknown",
            writable=True, leakable=False, notes="手动添加的模拟地址（占位）",
        )
        self.state.simulated_addresses.append(sim)
        self.selected_sim_id = sid
        self.last_feedback = f"已添加 {sid}；请填写 addr / semantic / content（均为占位值）"
        self.refresh()

    def add_sim_template(self, key: str) -> None:
        try:
            sim = create_from_template(self.state, key)
        except KeyError as exc:
            self.last_feedback = f"添加模板失败：{exc}"
            self.refresh()
            return
        self.selected_sim_id = sim.id
        self.last_feedback = (
            f"已从模板添加 {sim.id}（semantic={sim.semantic}, size={sim.size:#x}）；"
            "addr 留空，请填写占位地址"
        )
        self.refresh()

    def update_simulated(self, old_id: str, sim: SimulatedAddress) -> None:
        index = next((i for i, item in enumerate(self.state.simulated_addresses) if item.id == old_id), None)
        if index is None:
            self.last_feedback = f"更新模拟地址失败：{old_id} 不存在"
            self.refresh()
            return
        if sim.id != old_id and self.state.sim_by_id(sim.id) is not None:
            self.last_feedback = f"更新模拟地址失败：id {sim.id} 已存在"
            self.refresh()
            return
        self.state.simulated_addresses[index] = sim
        self.selected_sim_id = sim.id
        self.last_feedback = f"已更新模拟地址 {sim.id}（占位内容，不执行内存访问）"
        self.refresh()

    def delete_simulated(self, sim_id: str) -> None:
        before = len(self.state.simulated_addresses)
        self.state.simulated_addresses[:] = [s for s in self.state.simulated_addresses if s.id != sim_id]
        if len(self.state.simulated_addresses) == before:
            self.last_feedback = f"删除模拟地址失败：{sim_id} 不存在"
        else:
            self.last_feedback = f"已删除模拟地址 {sim_id}"
            if self.selected_sim_id == sim_id:
                self.selected_sim_id = self.state.simulated_addresses[0].id if self.state.simulated_addresses else None
        self.refresh()

    def add_missing_for_selected_path(self) -> None:
        path = self.selected_path()
        if path is None:
            self.last_feedback = "没有选中的攻击路径"
            self.refresh()
            return
        if not path.missing_simulated:
            self.last_feedback = f"{path.name} 当前没有缺失的模拟地址语义"
            self.refresh()
            return
        created = add_missing_simulated(self.state, path.missing_simulated, path.missing_templates)
        if not created:
            self.last_feedback = f"{path.name} 的缺失语义无法匹配模板：{', '.join(path.missing_simulated)}"
            self.refresh()
            return
        self.selected_sim_id = created[0].id
        names = ", ".join(f"{sim.id}({sim.semantic})" for sim in created)
        self.last_feedback = f"已为 {path.name} 添加缺失的模拟地址模板：{names}；addr 留空，请填写"
        self.refresh()

    def locate_chunk_from_bin_inspector(self, chunk_id: str | None) -> None:
        if chunk_id and chunk_id in self.state.chunks:
            self.selected_chunk_id = chunk_id
            self.last_feedback = f"已从 Bin 检查器定位到 {chunk_id}（内容为占位模型）"
        self.refresh()
