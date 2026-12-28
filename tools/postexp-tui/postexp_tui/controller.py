"""UI-independent workbench controller for postexp-tui.

All application state and pure business logic that used to live in the
old UI mixins now lives here.  The CustomTkinter GUI and the headless tests
both drive this controller; it imports no GUI toolkit and never touches the
network, the filesystem or an external process.

Everything it returns is plain data (strings, dataclasses, spans, candidate
suggestions) so the presentation layer stays a thin renderer.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .config_loader import load_registry
from .constants import (
    ECHO_MODE_ORDER,
    ECHO_MODES,
    STAGE_ORDER,
    STAGE_SHORT,
    STAGES,
)
from .encoders import ENCODER_OPERATIONS, OPERATION_LABELS, apply_operation
from .models import (
    ChainStep,
    CompletionCandidate,
    EchoPreset,
    FilterAssumption,
    PostStagePreset,
    PresetBase,
    StrategyPreset,
    TemplatePreset,
    VectorPreset,
    VersionNote,
)
from .pipeline import Pipeline, compose_preview, remove_block
from .placeholders import (
    find_placeholder_names,
    one_line,
    ordered_placeholder_spans,
)
from .recommender import Recommendation, RecommendationReport, Recommender
from .registry import Registry

__all__ = [
    "DETAIL_PLACEHOLDER",
    "PanelItem",
    "RecPanelEntry",
    "RecommendationView",
    "ChainTag",
    "WorkbenchController",
]

DETAIL_PLACEHOLDER = (
    "点击条目查看详情：骨架、用途、前置条件、版本依赖与风险。\n"
    "知识提示类条目不插入，也不发送任何内容。"
)


def _mode_label(mode: str) -> str:
    return ECHO_MODES.get(mode, mode)


def _stage_label(stage: str) -> str:
    return STAGES.get(stage, stage)


# ---------------------------------------------------------------------------
# View data structures (plain data; no toolkit imports)
# ---------------------------------------------------------------------------
@dataclass
class PanelItem:
    """One row in a left-pane list panel."""

    kind: str  # "heading" | "preset" | "muted"
    label: str = ""
    action_kind: str = ""  # vector / template / echo / poststage / strategy / switch-service
    preset_id: str = ""
    service_id: str = ""
    stage: str = ""
    tooltip: str = ""


@dataclass
class ChainTag:
    uid: int
    label: str
    tooltip: str


@dataclass
class RecRow:
    applicable: bool
    info: str
    button_label: str = ""
    button_kind: str = ""  # "recommend-vector" | "recommend-echo"
    preset_id: str = ""


@dataclass
class RecPanelEntry:
    kind: str  # "heading" | "warning" | "caveat" | "rec" | "muted"
    text: str = ""
    row: RecRow | None = None


@dataclass
class RecommendationView:
    summary: str
    entries: list[RecPanelEntry] = field(default_factory=list)


class WorkbenchController:
    """Stateful, toolkit-free controller for the skeleton workbench."""

    def __init__(
        self,
        registry: Registry | None = None,
        *,
        initial_service: str = "redis",
        initial_stage: str | None = None,
        initial_echo: str = "direct",
        project_dir: str | None = None,
        user_dir: str | None = None,
    ) -> None:
        self.registry = registry or load_registry(project_dir=project_dir, user_dir=user_dir)
        self.startup_warning = ""

        service_id = initial_service if initial_service in self.registry.services else ""
        if not service_id:
            service_id = (
                "redis" if "redis" in self.registry.services
                else next(iter(self.registry.services))
            )
            self.startup_warning = f"未知服务 {initial_service!r}，已回退为 {service_id}"
        self.current_service_id = service_id

        if initial_stage is None:
            self.current_stage = self.registry.first_stage_for(service_id)
        elif initial_stage in STAGES:
            self.current_stage = initial_stage
        else:
            self.current_stage = self.registry.first_stage_for(service_id)
            self.startup_warning = f"未知阶段 {initial_stage!r}，已回退为 {self.current_stage}"
        self.current_echo = initial_echo if initial_echo in ECHO_MODES else "direct"

        self.pipeline = Pipeline()
        self.recommender = Recommender(self.registry)
        self.chain: list[ChainStep] = []
        self._step_counter = 0
        self.selected_assumptions: set[str] = set()
        self.search_query = ""

        self.working_text = ""
        self.pending_selection: tuple[int, int] | None = None
        self.pending_cursor: int | None = None

        self.completion_open = False
        self.completion_candidates: list[CompletionCandidate] = []
        self.completion_span: tuple[int, int] | None = None
        self.completion_mode = "command"

        self.placeholder_priority: tuple[str, ...] = ()
        self._placeholder_index = 0

        self.aux_text = ""
        self.aux_label = ""
        self.last_preview = ""
        self.copy_feedback = ""
        self.report: RecommendationReport | None = None

        self.encoder_follow = True
        self.encoder_op = "url_encode"
        self.encoder_source = ""
        self.encoder_output = ""
        self.encoder_status = ""
        self.encoder_last_result = ""
        self.encoder_last_ok = True
        self.encoder_last_op = "url_encode"

        self.version_rows: list[tuple[str, VersionNote]] = []
        self._messages: list[tuple[str, str]] = []

        self._refresh_report()
        self._refresh_preview()
        try:
            self.run_encoder(self.encoder_op)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Messaging
    # ------------------------------------------------------------------
    def notify(self, message: str, severity: str = "info", timeout: float = 3.0) -> None:
        self._messages.append((severity, message))

    def drain_messages(self) -> list[tuple[str, str]]:
        messages = self._messages
        self._messages = []
        return messages

    # ------------------------------------------------------------------
    # Convenience properties
    # ------------------------------------------------------------------
    @property
    def profile(self):
        return self.registry.services[self.current_service_id]

    @property
    def service(self):
        return self.profile

    @property
    def stage_label(self) -> str:
        return _stage_label(self.current_stage)

    @property
    def echo_label(self) -> str:
        return _mode_label(self.current_echo)

    def next_step_uid(self) -> int:
        self._step_counter += 1
        return self._step_counter

    # ------------------------------------------------------------------
    # Option lists
    # ------------------------------------------------------------------
    def service_options(self) -> list[tuple[str, str]]:
        return [(service.name, service.id) for service in self.registry.services.values()]

    def stage_options(self) -> list[tuple[str, str]]:
        return [(STAGES[stage], stage) for stage in STAGE_ORDER]

    def echo_options(self) -> list[tuple[str, str]]:
        return [(ECHO_MODES[mode], mode) for mode in ECHO_MODE_ORDER]

    def encoder_operation_options(self) -> list[tuple[str, str]]:
        return [(label, op_id) for op_id, label in ENCODER_OPERATIONS]

    # ------------------------------------------------------------------
    # Service / stage / echo switching
    # ------------------------------------------------------------------
    def switch_service(
        self,
        service_id: str,
        *,
        auto_tab: bool = True,
        fallback: bool = True,
        refresh: bool = True,
    ) -> bool:
        service_id = str(service_id).strip().lower()
        if service_id not in self.registry.services:
            self.notify(f"未知服务：{service_id}", "warning", 3)
            return False
        self.current_service_id = service_id
        if fallback and self.current_stage not in ("echo", "persistence", "privesc", "lateral"):
            if not self.registry.has_vectors_in_stage(service_id, self.current_stage):
                self.current_stage = self.registry.first_stage_for(service_id)
        self.copy_feedback = ""
        self.hide_completion()
        self._refresh_report()
        self._refresh_preview()
        return True

    def set_stage(self, stage: str, *, refresh: bool = True) -> bool:
        if stage not in STAGES:
            self.notify(f"未知阶段：{stage}", "warning", 3)
            return False
        self.current_stage = stage
        self.hide_completion()
        self.copy_feedback = ""
        self._refresh_report()
        self._refresh_preview()
        return True

    def set_echo_mode(self, mode: str, *, refresh: bool = True) -> bool:
        if mode not in ECHO_MODES:
            self.notify(f"未知回显方式：{mode}", "warning", 3)
            return False
        self.current_echo = mode
        self.copy_feedback = ""
        self._refresh_report()
        self._refresh_preview()
        return True

    def echo_layer_text(self) -> str:
        return self.registry.echo_layer_text(self.current_echo)

    # ------------------------------------------------------------------
    # Working text & input editing
    # ------------------------------------------------------------------
    def set_working_text(self, text: str) -> None:
        self.working_text = text

    def set_input_text(self, text: str) -> None:
        """Programmatic replacement of the working buffer."""
        self.working_text = text
        self._refresh_report()
        self._refresh_preview()

    def on_user_input_changed(self, text: str) -> None:
        self.working_text = text
        self.copy_feedback = ""
        self._refresh_preview()
        if self.encoder_follow:
            try:
                self.load_encoder_source_from_input()
                self.run_encoder()
            except Exception:
                pass

    def find_placeholders(self) -> list:
        return ordered_placeholder_spans(self.working_text, self.placeholder_priority)

    def select_first_placeholder(self) -> None:
        spans = self.find_placeholders()
        if not spans:
            self.pending_cursor = len(self.working_text)
            return
        self._placeholder_index = 0
        self.pending_selection = (spans[0].start, spans[0].end)

    def cursor_to_end(self) -> None:
        self.pending_cursor = len(self.working_text)

    def step_placeholder(
        self,
        selection: tuple[int, int] | None,
        cursor_offset: int,
        direction: int = 1,
    ) -> tuple[int, int] | None:
        """Return the next/previous placeholder span given the current state."""
        spans = self.find_placeholders()
        if not spans:
            return None
        exact = None
        if selection is not None:
            exact = next(
                (i for i, span in enumerate(spans)
                 if selection[0] == span.start and selection[1] == span.end),
                None,
            )
        if exact is not None:
            index = (exact + direction) % len(spans)
        else:
            inside = next(
                (i for i, span in enumerate(spans)
                 if span.start <= cursor_offset <= span.end),
                None,
            )
            if inside is not None:
                index = (inside + direction) % len(spans)
            elif direction > 0:
                after = [i for i, span in enumerate(spans) if span.start >= cursor_offset]
                index = after[0] if after else 0
            else:
                before = [i for i, span in enumerate(spans) if span.end <= cursor_offset]
                index = before[-1] if before else len(spans) - 1
        self._placeholder_index = index
        return (spans[index].start, spans[index].end)

    # ------------------------------------------------------------------
    # Preview / warning / status
    # ------------------------------------------------------------------
    def _refresh_preview(self) -> None:
        echo_text = self.echo_layer_text()
        self.last_preview = compose_preview(
            self.working_text, echo_text, self.aux_text, self.aux_label
        )

    def preview_meta_text(self) -> str:
        echo_text = self.echo_layer_text()
        # placeholder count over working text + echo layer
        names = set()
        for match in re.finditer(r"\{([A-Z][A-Z0-9_]*)\}", self.working_text + "\n" + echo_text):
            names.add(match.group(1))
        layer_note = "追加" if echo_text.strip() else "不追加"
        return (
            f"链 {len(self.chain)} 步 · 占位符 {len(names)} 个 · "
            f"回显 {self.echo_label}（{layer_note}）"
        )

    def preview_advice_text(self) -> str:
        report = self.report
        if report is None or not report.selected_assumptions:
            return ""
        picks: list[str] = []
        for rec in report.applicable_vectors:
            reason = next((r for r in rec.reasons if r.startswith("适用假设")), "")
            if reason:
                picks.append(f"{rec.preset.name}｜{reason}")
            if len(picks) >= 2:
                break
        if len(picks) < 3:
            for rec in report.applicable_echoes:
                reason = next((r for r in rec.reasons if r.startswith("适用假设")), "")
                if reason:
                    picks.append(f"{rec.preset.name}｜{reason}")
                if len(picks) >= 3:
                    break
        if not picks:
            picks = [rec.preset.name for rec in report.applicable_vectors[:2]]
        text = (
            "推荐标注（假设推演）：" + "；".join(picks)
            if picks else "推荐标注（假设推演）：无直接适用项"
        )
        if report.warnings:
            text += " ｜ 冲突：" + report.warnings[0]
        return text

    def current_compat_hint(self):
        for hint in self.profile.syntax_hints():
            try:
                match = re.search(hint.pattern, self.working_text, re.MULTILINE)
            except re.error:
                continue
            if match:
                return hint, match
        return None

    def inline_warning(self) -> tuple[str, bool]:
        lines: list[str] = []
        found = self.current_compat_hint()
        if found:
            hint, _match = found
            lines.append(
                f"⚠ 语法不兼容（当前服务 {self.profile.name}）：检测到 {hint.label}。"
                f"建议骨架：{hint.replacement}"
                + (f" —— {hint.note}" if hint.note else "")
            )
        warnings = self.report.warnings if self.report is not None else []
        if warnings:
            extra = "" if len(warnings) <= 3 else f" 等 {len(warnings)} 项"
            lines.append("⚠ 假设冲突：" + "；".join(warnings[:3]) + extra)
        return "\n".join(lines), found is not None

    def apply_compat_rewrite(self) -> None:
        found = self.current_compat_hint()
        if not found:
            return
        hint, _match = found
        old = self.working_text
        lines = old.splitlines()
        changed = False
        new_lines: list[str] = []
        for line in lines:
            try:
                if re.search(hint.pattern, line, re.MULTILINE):
                    new_lines.append(hint.replacement)
                    changed = True
                else:
                    new_lines.append(line)
            except re.error:
                new_lines.append(line)
        if not changed:
            return
        new_text = "\n".join(new_lines)
        if old.endswith("\n") and new_text:
            new_text += "\n"
        self.working_text = new_text.rstrip("\n")
        self.placeholder_priority = tuple(find_placeholder_names(hint.replacement))
        self._placeholder_index = 0
        self.select_first_placeholder()
        self.copy_feedback = "已替换为当前服务等价写法（仅语法骨架）"
        self._refresh_preview()

    def status_text(self) -> str:
        text = self.working_text
        chars = len(text)
        lines = text.count("\n") + 1 if text else 0
        selected = self.selected_assumption_ids()
        status_text = (
            f"服务 {self.profile.name} · 阶段 {self.stage_label} · 回显 {self.echo_label} · "
            f"技术链 {len(self.chain)} 步 · 假设 {len(selected)} 项"
            + ("（已勾选）" if selected else "（未启用）")
            + f" · 长度 {chars} 字符 / {lines} 行"
        )
        if self.copy_feedback:
            status_text += f" · {self.copy_feedback}"
        warnings = self.report.warnings if self.report is not None else []
        if warnings:
            more = "" if len(warnings) == 1 else f" 等 {len(warnings)} 项"
            status_text += f"\n⚠ 冲突：{warnings[0]}{more}"
        else:
            status_text += " · 假设无冲突"
        return status_text

    def copy_preview(self) -> tuple[str, bool]:
        text = self.last_preview
        if not text.strip():
            self.copy_feedback = "预览为空，无可复制内容"
            self.notify("预览为空，无可复制内容", "warning", 3)
            return "", False
        self.copy_feedback = f"已复制当前预览（{len(text)} 字符）"
        self.notify("已复制当前预览到剪贴板（同时保留在只读预览区，可手动选择复制）", "info", 2)
        return text, True

    # ------------------------------------------------------------------
    # Fingerprint / service summary / detail text
    # ------------------------------------------------------------------
    def fingerprint_text(self) -> str:
        text = self.working_text
        if not text.strip():
            return (
                "指纹提示\n输入探测骨架后，这里会提示该骨架常见于哪些服务。\n"
                "仅作本地语法对照，不发送请求、不自动判定目标。"
            )
        matches = self.registry.fingerprint(text)
        if not matches:
            return (
                "指纹提示\n未匹配到内置探测骨架。\n"
                "本工具不访问目标，仅做本地语法相似度提示。"
            )
        lines = ["指纹提示（仅知识对照，不判定目标）"]
        for skeleton, services in matches:
            lines.append(f"「{one_line(skeleton, 48)}」常见于：{'、'.join(services)}")
        lines.append("说明：同一骨架可能在多个服务中语义不同；请结合授权环境上下文判断。")
        return "\n".join(lines)

    def service_summary_text(self) -> str:
        profile = self.profile
        lines: list[str] = []
        lines.append(f"当前服务：{profile.name}（{profile.id}）")
        lines.append(f"默认端口：{profile.display_port()}    认证模式：{profile.auth_text()}")
        if profile.summary:
            lines.append(profile.summary)
        lines.append("")
        lines.append(f"当前阶段：{self.stage_label}（{self.current_stage}）")
        lines.append(f"当前回显：{self.echo_label}（{self.current_echo}）")
        lines.append("")
        lines.append("── 版本依赖 ──")
        lines.append(profile.version_notes() or "（未声明）")
        lines.append("")
        lines.append("── 前置条件（不满足时 UI 只给警告，不隐藏条目） ──")
        prereqs = profile.prerequisites()
        if prereqs:
            for item in prereqs:
                lines.append(f"• {item}")
        else:
            lines.append("• （未声明）")
        lines.append("")
        lines.append("── 限制与边界 ──")
        lines.append(profile.limitations() or "（未声明）")
        lines.append("")
        lines.append("── 沙箱 / 权限 / 配置开关 ──")
        lines.append(profile.sandbox_notes() or "（未声明）")
        lines.append("")
        lines.append("── 常见关键字过滤候选（仅提示） ──")
        lines.append("、".join(profile.keyword_blacklist()) or "（未声明）")
        if self.registry.load_warnings:
            lines.append("")
            lines.append(f"── 预设加载警告（{len(self.registry.load_warnings)}） ──")
            for warning in self.registry.load_warnings[:8]:
                lines.append(f"• {warning}")
        return "\n".join(lines)

    def detail_text(self, preset: PresetBase) -> str:
        service = self.registry.services.get(preset.service_scope)
        service_name = service.name if service else preset.service_scope
        lines = [
            f"[{preset.kind}] {preset.name}",
            f"ID：{preset.id}",
            f"服务：{service_name}（{preset.service_scope}） | 阶段：{_stage_label(preset.stage)}（{preset.stage}） | 类别：{preset.category}",
        ]
        if getattr(preset, "mode", ""):
            lines.append(
                f"回显方式：{_mode_label(preset.mode)}（{preset.mode}） | 自动追加到回显层："
                f"{'是' if getattr(preset, 'include_in_layer', False) else '否'}"
            )
        lines.append("")
        if preset.note_only or not preset.skeleton.strip():
            lines.append("骨架：（知识提示，无可插入骨架）")
        else:
            lines.append("骨架：")
            lines.append(preset.skeleton)
        lines.append("")
        lines.append("说明：" + (preset.description or "（未提供）"))
        if preset.injection_use:
            lines.append("注入用途 / 上下文：" + preset.injection_use)
        lines.append("")
        if preset.prerequisites:
            lines.append("前置条件：")
            for item in preset.prerequisites:
                lines.append(f"  • {item}")
        else:
            lines.append("前置条件：（未声明；仍需在授权环境确认）")
        lines.append("")
        lines.append("版本依赖：" + (preset.version_notes or "（未声明）"))
        lines.append("风险 / 限制提示：" + (preset.risk_note or "（未声明）"))
        if preset.placeholder_names:
            lines.append(
                "占位符（按导航顺序优先）："
                + "、".join("{" + n + "}" for n in preset.placeholder_names)
            )
        if preset.conflicts:
            names = [
                self.registry.assumptions[a].name if a in self.registry.assumptions else a
                for a in preset.conflicts
            ]
            lines.append("显式冲突假设：" + "、".join(names))
        if preset.applicable_when:
            names = [
                self.registry.assumptions[a].name if a in self.registry.assumptions else a
                for a in preset.applicable_when
            ]
            lines.append("作为替代骨架更适用的假设：" + "、".join(names))
        if preset.note_only and preset.skeleton.strip():
            lines.append("说明：该条目标记为提示型，点击不会插入骨架。")
        lines.append("")
        lines.append("提示：本工具只生成/展示字符串骨架，不连接目标、不执行命令、不构造完整利用链。")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Reference tables
    # ------------------------------------------------------------------
    def version_entries(self) -> list[tuple[str, VersionNote]]:
        entries: list[tuple[str, VersionNote]] = []
        for service in self.registry.services.values():
            for row in service.version_matrix():
                entries.append((service.id, row))
        return entries

    def service_detail_text(self, service_id: str) -> str:
        service = self.registry.services.get(service_id)
        if service is None:
            return "（未知服务）"
        lines = [
            f"{service.name}（{service.id}）",
            f"默认端口：{service.display_port()} | 认证模式：{service.auth_text()}",
            "",
            "探测骨架：",
        ]
        if service.probe_skeletons():
            lines.extend(f"  • {item}" for item in service.probe_skeletons())
        else:
            lines.append("  • （未声明）")
        lines.append("命令执行向量 ID：" + (", ".join(service.command_exec_vectors()) or "（无直接命令执行向量）"))
        lines.append("写文件向量 ID：" + (", ".join(service.write_file_vectors()) or "（无）"))
        lines.append("持久化向量 ID：" + (", ".join(service.persistence_vectors()) or "（无）"))
        lines.append("")
        lines.append("版本依赖：" + service.version_notes())
        lines.append("")
        lines.append("前置条件：")
        if service.prerequisites():
            lines.extend(f"  • {item}" for item in service.prerequisites())
        else:
            lines.append("  • （未声明）")
        lines.append("")
        lines.append("限制与边界：" + service.limitations())
        lines.append("沙箱 / 权限：" + service.sandbox_notes())
        lines.append("关键字过滤候选：" + ("、".join(service.keyword_blacklist()) or "（未声明）"))
        return "\n".join(lines)

    def version_detail_text(self, service_id: str, row: VersionNote) -> str:
        lines = [
            f"服务：{service_id}",
            f"特性 / 向量：{row.feature}",
            f"版本范围：{row.version_range or '（未声明）'}",
            "前置条件：",
        ]
        if row.prerequisites:
            lines.extend(f"  • {item}" for item in row.prerequisites)
        else:
            lines.append("  • （未声明）")
        lines.append("风险 / 限制：" + (row.risk_note or "（未声明）"))
        lines.append("")
        lines.append("提示：版本速查仅为知识索引；不指纹识别、不发送请求、不自动判定目标版本。")
        return "\n".join(lines)

    def service_diff_rows(self) -> list[tuple[str, tuple[str, ...]]]:
        rows: list[tuple[str, tuple[str, ...]]] = []
        for service in self.registry.services.values():
            rows.append((
                service.id,
                (
                    service.name,
                    service.display_port(),
                    " / ".join(service.auth_modes),
                    " ; ".join(service.probe_skeletons()) or "—",
                    ", ".join(service.command_exec_vectors()) or "—",
                    ", ".join(service.write_file_vectors()) or "—",
                    ", ".join(service.persistence_vectors()) or "—",
                    service.version_notes(),
                    service.limitations(),
                ),
            ))
        return rows

    def build_version_rows(self) -> list[tuple[str, str, VersionNote, tuple[str, ...]]]:
        self.version_rows = self.version_entries()
        rows = []
        for index, (service_id, row) in enumerate(self.version_rows):
            rows.append((
                f"v{index}",
                service_id,
                row,
                (
                    service_id,
                    row.feature,
                    row.version_range,
                    " ; ".join(row.prerequisites) or "—",
                    row.risk_note,
                ),
            ))
        return rows

    # ------------------------------------------------------------------
    # Vector panels (left pane)
    # ------------------------------------------------------------------
    def vector_button_label(self, vector: VectorPreset, *, show_service: bool = False) -> str:
        stage_short = STAGE_SHORT.get(vector.stage, vector.stage)
        if show_service:
            service = self.registry.services.get(vector.service_scope)
            service_name = service.name if service else vector.service_scope
            first = f"[{service_name} · {stage_short}] {vector.name}"
        else:
            first = f"[{stage_short}] {vector.name}"
        if vector.note_only or not vector.skeleton.strip():
            second = "（知识提示，不插入骨架）"
        else:
            second = "  ".join(
                line.strip() for line in vector.skeleton.strip().splitlines() if line.strip()
            )
        return first + "\n" + one_line(second, 74)

    def _vector_items(self, vectors: list[VectorPreset], *, show_service: bool = False) -> list[PanelItem]:
        return [
            PanelItem(
                kind="preset",
                label=self.vector_button_label(vector, show_service=show_service),
                action_kind="vector",
                preset_id=vector.id,
                service_id=vector.service_scope,
                stage=vector.stage,
                tooltip=one_line(vector.description or vector.name, 120),
            )
            for vector in vectors
        ]

    def _group_heading(self, stage: str, count: int) -> PanelItem:
        return PanelItem(
            kind="heading",
            label=f"── {_stage_label(stage)}（{stage}）· {count} 项 ──",
        )

    def vector_panel(self, panel: str) -> tuple[str, list[PanelItem]]:
        """Return (heading, items) for the 'redis' or 'other' panel."""
        query = self.search_query.strip()
        if query:
            results = self.registry.search_vectors(query)
            heading = (
                f"搜索结果 · 向量 {len(results)} 项（全局，按相关度；点击自动切换服务/阶段）"
                if panel == "redis"
                else f"搜索结果 · 向量 {len(results)} 项（全局，按相关度）"
            )
            items = self._vector_items(results[:80], show_service=True)
            if len(results) > 80:
                items.append(PanelItem(kind="muted", label="仅显示前 80 项，请细化关键词。"))
            if not items:
                items = [PanelItem(kind="muted", label="（没有匹配的向量）")]
            return heading, items

        if panel == "redis":
            redis_vectors = self.registry.vectors_for("redis")
            heading = (
                f"Redis 向量 · 当前阶段：{self.stage_label}"
                f"（共 {len(redis_vectors)} 项，当前阶段优先）"
            )
            items: list[PanelItem] = []
            for stage, group_items in self.registry.ordered_vector_groups("redis", self.current_stage):
                items.append(self._group_heading(stage, len(group_items)))
                items.extend(self._vector_items(group_items))
            if not items:
                items.append(PanelItem(kind="muted", label="（没有 Redis 向量）"))
            return heading, items

        # Other services tab
        if self.current_service_id != "redis":
            items_other = self.registry.vectors_for(self.current_service_id)
            heading = (
                f"{self.profile.name} 向量 · 当前阶段：{self.stage_label}"
                f"（共 {len(items_other)} 项，当前阶段优先）"
            )
            items = []
            for stage, group_items in self.registry.ordered_vector_groups(
                self.current_service_id, self.current_stage
            ):
                items.append(self._group_heading(stage, len(group_items)))
                items.extend(self._vector_items(group_items))
            if not items:
                items.append(
                    PanelItem(kind="muted", label="当前服务暂无向量；可在服务与阶段面板查看版本与限制说明。")
                )
            return heading, items

        heading = "其他服务向量 · 点击服务条目切换；点向量自动切换服务/阶段"
        items = []
        for service in self.registry.services.values():
            if service.id == "redis":
                continue
            all_vectors = self.registry.vectors_for(service.id)
            items.append(
                PanelItem(
                    kind="preset",
                    label=(
                        f"切换到 {service.name} · 默认端口 {service.display_port()} · "
                        f"共 {len(all_vectors)} 项"
                    ),
                    action_kind="switch-service",
                    preset_id=service.id,
                    service_id=service.id,
                )
            )
            selected: list[VectorPreset] = []
            for stage in [self.current_stage] + [s for s in STAGE_ORDER if s != self.current_stage]:
                for vector in self.registry.vectors_for(service.id, stage):
                    if vector not in selected:
                        selected.append(vector)
                if len(selected) >= 4:
                    break
            selected = selected[:4]
            for vector in selected:
                items.append(
                    PanelItem(
                        kind="preset",
                        label=self.vector_button_label(vector, show_service=True),
                        action_kind="vector",
                        preset_id=vector.id,
                        service_id=service.id,
                        stage=vector.stage,
                    )
                )
        return heading, items

    # ------------------------------------------------------------------
    # Post-stage / echo panel
    # ------------------------------------------------------------------
    def echo_presets(self) -> list[EchoPreset]:
        return list(self.registry.echoes.values())

    def poststage_presets(self) -> list[PostStagePreset]:
        return list(self.registry.poststage.values())

    def _poststage_button_label(self, preset: PostStagePreset) -> str:
        stage_short = STAGE_SHORT.get(preset.stage, preset.stage)
        first = f"[{stage_short}] {preset.name}"
        second = (
            "（知识提示，不插入骨架）"
            if preset.note_only or not preset.skeleton.strip()
            else preset.skeleton
        )
        return first + "\n" + one_line(
            "  ".join(line.strip() for line in second.splitlines() if line.strip()), 74
        )

    def echo_button_label(self, preset: EchoPreset) -> str:
        if preset.include_in_layer and preset.mode in ECHO_MODES:
            prefix = "[回显方式]"
            second = (
                f"点击切换回显方式：{_mode_label(preset.mode)}"
                if preset.skeleton.strip()
                else "点击切换为无回显层"
            )
        else:
            prefix = "[回显骨架]"
            second = "  ".join(
                line.strip() for line in preset.skeleton.splitlines() if line.strip()
            ) or "（无骨架）"
        return f"{prefix} {preset.name} · {_mode_label(preset.mode)}\n" + one_line(second, 74)

    def poststage_panel(self) -> tuple[str, list[PanelItem]]:
        heading = f"后阶段与回显 · 当前阶段：{self.stage_label} · 回显：{self.echo_label}"
        items: list[PanelItem] = [
            PanelItem(
                kind="heading",
                label="── 回显骨架（点击“回显方式”类条目会切换顶部回显选择） ──",
            )
        ]
        for preset in self.echo_presets():
            items.append(
                PanelItem(
                    kind="preset",
                    label=self.echo_button_label(preset),
                    action_kind="echo",
                    preset_id=preset.id,
                    stage=preset.stage,
                    tooltip=one_line(preset.description, 120),
                )
            )
        current_items = self.registry.poststage_by_stage.get(self.current_stage, [])
        ordered_stages = (
            ([self.current_stage] if current_items else [])
            + [s for s in STAGE_ORDER if s != self.current_stage]
        )
        for stage in ordered_stages:
            stage_items = self.registry.poststage_by_stage.get(stage, [])
            if not stage_items:
                continue
            items.append(
                PanelItem(
                    kind="heading",
                    label=f"── 后阶段 · {_stage_label(stage)}（{stage}）· {len(stage_items)} 项 ──",
                )
            )
            for preset in stage_items:
                items.append(
                    PanelItem(
                        kind="preset",
                        label=self._poststage_button_label(preset),
                        action_kind="poststage",
                        preset_id=preset.id,
                        stage=preset.stage,
                        tooltip=one_line(preset.description, 120),
                    )
                )
        return heading, items

    # ------------------------------------------------------------------
    # Template / strategy panel
    # ------------------------------------------------------------------
    def strategy_button_label(self, strategy: StrategyPreset) -> str:
        scope = (
            "通用" if strategy.service_scope == "generic"
            else self.registry.services.get(strategy.service_scope, None)
        )
        scope_label = (
            "通用" if strategy.service_scope == "generic"
            else (scope.name if scope else strategy.service_scope)
        )
        chain = " → ".join(strategy.steps)
        return f"[策略 · {scope_label}] {strategy.name}\n{one_line(chain, 78)}"

    def template_button_label(self, preset: TemplatePreset, *, show_service: bool = False) -> str:
        stage_short = STAGE_SHORT.get(preset.stage, preset.stage)
        if show_service:
            service = self.registry.services.get(preset.service_scope)
            service_name = (
                service.name if service
                else ("通用" if preset.service_scope == "generic" else preset.service_scope)
            )
            first = f"[{service_name} · {stage_short}] {preset.name}"
        else:
            first = f"[{stage_short}] {preset.name}"
        return first + "\n" + one_line(preset.skeleton, 74)

    def template_panel(self) -> tuple[str, list[PanelItem]]:
        query = self.search_query.strip()
        items: list[PanelItem] = []
        if query:
            templates = self.registry.search_templates(query)
            strategies = self.registry.search_strategies(query)
            heading = (
                f"搜索结果 · 模板 {len(templates)} 项 · 策略 {len(strategies)} 项（全局）"
            )
            items.append(PanelItem(kind="heading", label=f"── 模板搜索结果（{len(templates)}） ──"))
            if templates:
                for preset in templates[:60]:
                    items.append(
                        PanelItem(
                            kind="preset",
                            label=self.template_button_label(preset, show_service=True),
                            action_kind="template",
                            preset_id=preset.id,
                            service_id=preset.service_scope,
                            stage=preset.stage,
                            tooltip=one_line(preset.description, 120),
                        )
                    )
            else:
                items.append(PanelItem(kind="muted", label="（没有匹配的模板）"))
            items.append(PanelItem(kind="heading", label=f"── 策略搜索结果（{len(strategies)}） ──"))
            if strategies:
                for strategy in strategies:
                    items.append(
                        PanelItem(
                            kind="preset",
                            label=self.strategy_button_label(strategy),
                            action_kind="strategy",
                            preset_id=strategy.id,
                            service_id=strategy.service_scope,
                            stage=strategy.stage,
                            tooltip=one_line(strategy.description + " " + strategy.note, 160),
                        )
                    )
            else:
                items.append(PanelItem(kind="muted", label="（没有匹配的策略）"))
            return heading, items

        heading = (
            f"模板与策略 · 当前服务：{self.profile.name} · 当前阶段：{self.stage_label}"
            f"（当前阶段优先；模板 {len(self.registry.templates)} 项 / "
            f"策略 {len(self.registry.strategies)} 项）"
        )
        for stage, group_items in self.registry.ordered_template_groups(
            self.current_service_id, self.current_stage
        ):
            items.append(
                PanelItem(
                    kind="heading",
                    label=f"── 模板 · {_stage_label(stage)}（{stage}）· {len(group_items)} 项 ──",
                )
            )
            for preset in group_items:
                items.append(
                    PanelItem(
                        kind="preset",
                        label=self.template_button_label(preset),
                        action_kind="template",
                        preset_id=preset.id,
                        service_id=preset.service_scope,
                        stage=preset.stage,
                        tooltip=one_line(preset.description, 120),
                    )
                )
        items.append(
            PanelItem(
                kind="heading",
                label="── 策略预设（一键生成骨架链；不自动执行，生成后可微调并移步重算） ──",
            )
        )
        preferred = [
            s for s in self.registry.strategies.values()
            if s.service_scope in (self.current_service_id, "generic")
        ]
        others = [s for s in self.registry.strategies.values() if s not in preferred]
        for strategy in preferred + others:
            items.append(
                PanelItem(
                    kind="preset",
                    label=self.strategy_button_label(strategy),
                    action_kind="strategy",
                    preset_id=strategy.id,
                    service_id=strategy.service_scope,
                    stage=strategy.stage,
                    tooltip=one_line(strategy.description + " " + strategy.note, 160),
                )
            )
        return heading, items

    # ------------------------------------------------------------------
    # Recommendation report / panel
    # ------------------------------------------------------------------
    def selected_assumption_ids(self) -> list[str]:
        return [aid for aid in self.registry.assumptions if aid in self.selected_assumptions]

    def _refresh_report(self) -> None:
        applied: list[PresetBase] = []
        for step in self.chain:
            preset = self.registry.resolve(step.item_id)
            if preset is not None:
                applied.append(preset)
        selected = self.selected_assumption_ids()
        self.report = self.recommender.report(
            self.current_service_id, self.current_stage, self.current_echo, selected, applied
        )

    def refresh_after_assumption_change(self) -> None:
        self._refresh_report()
        self._refresh_preview()

    def assumption_rows(self) -> list[FilterAssumption]:
        return self.registry.assumptions_in_order()

    def set_assumption(self, assumption_id: str, value: bool) -> None:
        if value:
            self.selected_assumptions.add(assumption_id)
        else:
            self.selected_assumptions.discard(assumption_id)
        self.hide_completion()
        self.copy_feedback = ""
        self._refresh_report()
        self._refresh_preview()

    def clear_assumptions(self) -> None:
        self.selected_assumptions.clear()
        self.hide_completion()
        self.copy_feedback = "已清空过滤器假设"
        self._refresh_report()
        self._refresh_preview()

    def assumption_count_text(self) -> str:
        selected = self.selected_assumption_ids()
        if selected:
            return f"已选 {len(selected)} 项（已勾选）"
        return "已选 0 项"

    def _recommendation_row(self, rec: Recommendation, kind: str) -> RecRow:
        preset = rec.preset
        lines: list[str] = []
        if rec.applicable:
            lines.append(f"● 适用 · {preset.name}")
        else:
            lines.append(f"○ 不适用 · {preset.name}")
        if kind == "echo":
            mode = getattr(preset, "mode", "direct")
            in_layer = getattr(preset, "include_in_layer", False)
            lines.append(
                f"  回显方式：{ECHO_MODES.get(mode, mode)}"
                + ("（追加到预览回显层）" if in_layer and mode in ("write_file", "oob", "blind") else "")
            )
        if preset.skeleton.strip():
            lines.append("  骨架：" + one_line(" ".join(preset.skeleton.splitlines()), 92))
        else:
            lines.append("  骨架：（不追加/不插入骨架）")
        if rec.applicable:
            for reason in rec.reasons[:3]:
                lines.append("  · " + reason)
            if kind == "vector":
                return RecRow(
                    applicable=True,
                    info="\n".join(lines),
                    button_label="应用",
                    button_kind="recommend-vector",
                    preset_id=preset.id,
                )
            if getattr(preset, "include_in_layer", False) and getattr(preset, "mode", "") in ECHO_MODES:
                label = "设为回显"
            else:
                label = "插入"
            return RecRow(
                applicable=True,
                info="\n".join(lines),
                button_label=label,
                button_kind="recommend-echo",
                preset_id=preset.id,
            )
        for assumption in rec.conflicts:
            lines.append(
                "  · " + (assumption.conflict_note or f"{assumption.name} 假设下该骨架不适用")
            )
        return RecRow(applicable=False, info="\n".join(lines))

    def recommendation_view(self) -> RecommendationView:
        report = self.report
        selected = self.selected_assumption_ids()
        if report is None:
            return RecommendationView(summary="")
        summary = (
            f"当前：{self.profile.name} / {self.stage_label} / {self.echo_label} · "
            f"已选假设 {len(selected)} 项 · 冲突 {len(report.warnings)} 条"
        )
        entries: list[RecPanelEntry] = []
        if report.warnings:
            entries.append(RecPanelEntry(kind="heading", text="── 冲突与警告 ──"))
            for warning in report.warnings[:8]:
                entries.append(RecPanelEntry(kind="warning", text="⚠ " + warning))
        for caveat in report.caveats:
            entries.append(RecPanelEntry(kind="caveat", text="ℹ " + caveat))
        entries.append(
            RecPanelEntry(
                kind="heading",
                text="── 推荐向量（当前服务，当前阶段优先；应用只插入骨架） ──",
            )
        )
        applicable = report.applicable_vectors
        if applicable:
            for rec in applicable[:10]:
                entries.append(RecPanelEntry(kind="rec", row=self._recommendation_row(rec, "vector")))
            if len(applicable) > 10:
                entries.append(
                    RecPanelEntry(
                        kind="muted",
                        text=f"… 另有 {len(applicable) - 10} 项适用向量，可在左侧向量面板查看或 Ctrl+F 搜索。",
                    )
                )
        else:
            entries.append(
                RecPanelEntry(
                    kind="muted",
                    text="当前假设下没有直接适用的向量；请对照下方不适用列表或调整假设。",
                )
            )
        conflicts = report.conflicting_vectors
        if conflicts:
            entries.append(
                RecPanelEntry(
                    kind="heading",
                    text="── 当前假设下不适用（保留以便对照，不隐藏） ──",
                )
            )
            for rec in conflicts[:8]:
                entries.append(RecPanelEntry(kind="rec", row=self._recommendation_row(rec, "vector")))
            if len(conflicts) > 8:
                entries.append(
                    RecPanelEntry(
                        kind="muted",
                        text=f"… 另有 {len(conflicts) - 8} 项不适用向量，左侧向量面板中仍全部保留。",
                    )
                )
        entries.append(
            RecPanelEntry(
                kind="heading",
                text="── 回显方式建议（直接 / 写文件 / 带外 / 时间盲注） ──",
            )
        )
        for rec in report.echoes:
            entries.append(RecPanelEntry(kind="rec", row=self._recommendation_row(rec, "echo")))
        return RecommendationView(summary=summary, entries=entries)

    # ------------------------------------------------------------------
    # Chain helpers
    # ------------------------------------------------------------------
    def chain_tags(self) -> list[ChainTag]:
        return [
            ChainTag(
                uid=step.uid,
                label=f"{index}. {step.name}  ✕",
                tooltip=(step.snapshot or "仅骨架标签，无中间快照")[:900],
            )
            for index, step in enumerate(self.chain, start=1)
        ]

    def remove_chain_step(self, step_uid: int) -> None:
        try:
            index = next(i for i, step in enumerate(self.chain) if step.uid == step_uid)
        except StopIteration:
            return
        self.hide_completion()
        step = self.chain[index]
        old_text = self.working_text
        new_text, found = remove_block(
            old_text, step.skeleton, hint_offset=step.inserted_offset
        )
        self.chain.pop(index)
        removed_len = len(old_text) - len(new_text)
        if found:
            self.working_text = new_text
            self._recompute_offsets_after_removal(index, removed_len, new_text)
            self._recompute_chain_snapshots(new_text)
            self.cursor_to_end()
        else:
            self._recompute_chain_snapshots(new_text)
            self.copy_feedback = "未在输入区找到该步原始骨架（可能已手动修改），已移除标签"
        if index < len(self.chain) and self.chain[index].placeholder_names:
            self.placeholder_priority = tuple(self.chain[index].placeholder_names)
        elif self.chain:
            self.placeholder_priority = tuple(self.chain[-1].placeholder_names)
        else:
            self.placeholder_priority = ()
        self._placeholder_index = 0
        self._refresh_report()
        self._refresh_preview()

    def _recompute_offsets_after_removal(
        self, removed_index: int, removed_len: int, new_text: str
    ) -> None:
        cursor = 0
        for i, step in enumerate(self.chain):
            if not step.skeleton:
                step.inserted_offset = cursor
                continue
            pos = new_text.find(step.skeleton, cursor)
            if pos < 0:
                pos = max(
                    cursor,
                    step.inserted_offset - (removed_len if i >= removed_index else 0),
                )
            step.inserted_offset = max(0, pos)
            step.separator_before = "\n" if pos > 0 else ""
            cursor = step.inserted_offset + len(step.skeleton)

    def _recompute_chain_snapshots(self, current_text: str) -> None:
        if not self.chain:
            return
        presets: list[PresetBase] = []
        for step in self.chain:
            preset = self.registry.resolve(step.item_id)
            if preset is None:
                return
            presets.append(preset)
        seed = current_text
        for step in reversed(self.chain):
            if not step.skeleton:
                continue
            seed, ok = remove_block(seed, step.skeleton, hint_offset=step.inserted_offset)
            if not ok:
                preview = compose_preview(
                    current_text, self.echo_layer_text(), self.aux_text, self.aux_label
                )
                for remaining in self.chain:
                    remaining.snapshot = preview
                return
        trace = self.pipeline.trace(seed, presets, self.echo_layer_text())
        for step, step_trace in zip(self.chain, trace.traces):
            step.snapshot = step_trace.snapshot

    def _append_preset(self, preset: PresetBase, *, kind: str | None = None) -> ChainStep | None:
        skeleton = preset.skeleton
        if not skeleton.strip():
            return None
        current = self.working_text
        prefix = "" if (not current or current.endswith("\n")) else "\n"
        offset = len(current) + len(prefix)
        self.working_text = current + prefix + skeleton
        step = ChainStep(
            uid=self.next_step_uid(),
            item_id=preset.id,
            kind=kind or preset.kind,
            name=preset.name,
            category=preset.category,
            stage=preset.stage,
            service_scope=preset.service_scope,
            skeleton=preset.skeleton,
            placeholder_names=tuple(preset.placeholder_names),
            inserted_text=preset.skeleton,
            inserted_offset=offset,
            separator_before=prefix,
        )
        self.chain.append(step)
        self.placeholder_priority = tuple(preset.placeholder_names) or tuple(
            find_placeholder_names(preset.skeleton)
        )
        self._placeholder_index = 0
        if self.placeholder_priority:
            self.select_first_placeholder()
        else:
            self.cursor_to_end()
        self._refresh_report()
        self._refresh_preview()
        step.snapshot = self.last_preview
        return step

    # ------------------------------------------------------------------
    # Applying presets
    # ------------------------------------------------------------------
    def apply_vector(self, vector_id: str, *, from_search: bool = False) -> None:
        vector = self.registry.vectors.get(vector_id)
        if vector is None:
            return
        self.hide_completion()
        if vector.service_scope != self.current_service_id:
            self.switch_service(vector.service_scope, auto_tab=False, fallback=True)
        if vector.stage != self.current_stage:
            self.set_stage(vector.stage)
        if vector.note_only or not vector.skeleton.strip():
            self.copy_feedback = ""
            self._refresh_preview()
            return
        self._append_preset(vector, kind="vector")

    def apply_echo_preset(self, preset_id: str) -> None:
        preset = self.registry.echoes.get(preset_id)
        if preset is None:
            return
        self.hide_completion()
        if preset.include_in_layer and preset.mode in ECHO_MODES:
            self.set_echo_mode(preset.mode)
            self.copy_feedback = f"回显方式：{_mode_label(preset.mode)}"
            return
        if preset.note_only or not preset.skeleton.strip():
            self.copy_feedback = "该回显条目为知识提示，未插入骨架"
            return
        self._append_preset(preset, kind="echo")

    def apply_poststage(self, preset_id: str) -> None:
        preset = self.registry.poststage.get(preset_id)
        if preset is None:
            return
        self.hide_completion()
        if preset.note_only or not preset.skeleton.strip():
            self.copy_feedback = "该后阶段条目为知识提示，未插入骨架"
            return
        self._append_preset(preset, kind="poststage")

    def apply_template(
        self,
        template_id: str,
        *,
        from_search: bool = False,
        cursor_offset: int | None = None,
    ) -> None:
        preset = self.registry.templates.get(template_id)
        if preset is None:
            return
        self.hide_completion()
        if preset.service_scope != "generic" and preset.service_scope != self.current_service_id:
            self.switch_service(preset.service_scope, auto_tab=False, fallback=True)
        if preset.stage != self.current_stage:
            self.set_stage(preset.stage)
        skeleton = preset.skeleton
        if not skeleton.strip():
            return
        if cursor_offset is not None:
            cursor = cursor_offset
        elif self.pending_cursor is not None:
            cursor = self.pending_cursor
        else:
            cursor = len(self.working_text)
        cursor = max(0, min(cursor, len(self.working_text)))
        offset = cursor
        self.working_text = (
            self.working_text[:offset] + skeleton + self.working_text[offset:]
        )
        step = ChainStep(
            uid=self.next_step_uid(),
            item_id=preset.id,
            kind="template",
            name=preset.name,
            category=preset.category,
            stage=preset.stage,
            service_scope=preset.service_scope,
            skeleton=preset.skeleton,
            placeholder_names=tuple(preset.placeholder_names),
            inserted_text=preset.skeleton,
            inserted_offset=offset,
            separator_before="",
        )
        self.chain.append(step)
        self.placeholder_priority = tuple(preset.placeholder_names) or tuple(
            find_placeholder_names(preset.skeleton)
        )
        self._placeholder_index = 0
        if self.placeholder_priority:
            self.select_first_placeholder()
        else:
            self.cursor_to_end()
        self._refresh_report()
        self._refresh_preview()
        step.snapshot = self.last_preview

    def apply_strategy(self, strategy_id: str) -> None:
        strategy = self.registry.strategies.get(strategy_id)
        if strategy is None:
            return
        self.hide_completion()
        presets = self.registry.resolve_many(strategy.steps)
        if not presets:
            self.notify("策略没有可解析的步骤", "warning")
            return
        if (
            strategy.service_scope != "generic"
            and strategy.service_scope in self.registry.services
        ):
            self.switch_service(
                strategy.service_scope, auto_tab=False, fallback=True, refresh=False
            )
        target_stage = strategy.stage if strategy.stage in STAGES else presets[0].stage
        if strategy.echo_mode and strategy.echo_mode in ECHO_MODES:
            self.current_echo = strategy.echo_mode
        self.current_stage = target_stage

        echo_text = self.echo_layer_text()
        trace = self.pipeline.trace("", presets, echo_text)
        steps: list[ChainStep] = []
        cursor = 0
        for index, preset in enumerate(presets):
            if preset.note_only or not preset.skeleton.strip():
                step = ChainStep(
                    uid=self.next_step_uid(),
                    item_id=preset.id,
                    kind=preset.kind,
                    name=preset.name,
                    category=preset.category,
                    stage=preset.stage,
                    service_scope=preset.service_scope,
                    skeleton=preset.skeleton,
                    placeholder_names=tuple(preset.placeholder_names),
                    inserted_text="",
                    inserted_offset=cursor,
                    separator_before="",
                    snapshot="",
                )
                steps.append(step)
                continue
            separator = "\n" if index > 0 else ""
            offset = cursor + len(separator)
            cursor = offset + len(preset.skeleton)
            step = ChainStep(
                uid=self.next_step_uid(),
                item_id=preset.id,
                kind=preset.kind,
                name=preset.name,
                category=preset.category,
                stage=preset.stage,
                service_scope=preset.service_scope,
                skeleton=preset.skeleton,
                placeholder_names=tuple(preset.placeholder_names),
                inserted_text=preset.skeleton,
                inserted_offset=offset,
                separator_before=separator,
                snapshot=trace.traces[index].snapshot if index < len(trace.traces) else "",
            )
            steps.append(step)
        self.chain = steps
        self.working_text = trace.output
        self.placeholder_priority = next(
            (tuple(step.placeholder_names) for step in steps if step.placeholder_names),
            tuple(find_placeholder_names(trace.output)),
        )
        self._placeholder_index = 0
        if self.placeholder_priority:
            self.select_first_placeholder()
        else:
            self.cursor_to_end()
        self.copy_feedback = "已生成策略骨架链（未执行）"
        self._refresh_report()
        self._refresh_preview()

    def clear_all(self) -> None:
        self.hide_completion()
        self.chain.clear()
        self.placeholder_priority = ()
        self._placeholder_index = 0
        self.working_text = ""
        self.pending_selection = None
        self.pending_cursor = 0
        self.aux_text = ""
        self.aux_label = ""
        self.copy_feedback = "已清空输入区、技术链与辅助输出"
        self._refresh_report()
        self._refresh_preview()

    # ------------------------------------------------------------------
    # Completion
    # ------------------------------------------------------------------
    def _completion_context(self, cursor_offset: int) -> tuple[str, str, int, int]:
        text = self.working_text
        cursor_offset = max(0, min(cursor_offset, len(text)))
        line_start = text.rfind("\n", 0, cursor_offset) + 1
        line_end = text.find("\n", cursor_offset)
        if line_end < 0:
            line_end = len(text)
        line = text[line_start:line_end]
        col = cursor_offset - line_start
        before = line[:col]
        placeholder_match = re.search(r"(\{[A-Za-z0-9_]*)$", before)
        if placeholder_match:
            return (
                "placeholder",
                placeholder_match.group(1),
                line_start + placeholder_match.start(),
                cursor_offset,
            )
        search = before.strip()
        start_col = len(before) - len(before.lstrip(" "))
        return "command", search, line_start + start_col, cursor_offset

    def _placeholder_candidates(self, token: str, limit: int = 12) -> list[CompletionCandidate]:
        prefix = token.lstrip("{").casefold()
        vocab: list[str] = []
        for vector in self.registry.vectors_for(self.current_service_id, self.current_stage):
            for name in vector.placeholder_names:
                if name not in vocab:
                    vocab.append(name)
        for template_preset in self.registry.templates_for_completion(
            self.current_service_id, self.current_stage
        ):
            for name in template_preset.placeholder_names:
                if name not in vocab:
                    vocab.append(name)
        for name in self.registry.placeholder_vocabulary():
            if name not in vocab:
                vocab.append(name)
        candidates: list[CompletionCandidate] = []
        for name in vocab:
            if prefix and not name.casefold().startswith(prefix):
                continue
            candidates.append(
                CompletionCandidate(
                    label=f"{{NAME}} 占位符".replace("NAME", name),
                    insert_text="{" + name + "}",
                    kind="placeholder",
                    placeholder_names=(name,),
                    detail="插入占位符",
                    source_id=name,
                )
            )
            if len(candidates) >= limit:
                break
        return candidates

    def _command_matches(self, search: str, preset: PresetBase) -> bool:
        q = search.casefold().strip()
        if not q:
            return False
        skeleton = preset.skeleton.casefold()
        lines = [line.strip() for line in skeleton.splitlines() if line.strip()]
        if any(line.startswith(q) for line in lines):
            return True
        if " " in q:
            return False
        if preset.id.casefold().startswith(q) or q in preset.id.casefold():
            return True
        if preset.name.casefold().startswith(q) or q in preset.name.casefold():
            return True
        tokens = re.findall(r"[a-z_][a-z0-9_.-]*", skeleton)
        return any(token.startswith(q) for token in tokens)

    def _build_completion_candidates(
        self, mode: str, token: str, manual: bool
    ) -> list[CompletionCandidate]:
        if mode == "placeholder":
            return self._placeholder_candidates(token)
        search = token.strip()
        candidates: list[CompletionCandidate] = []
        if not search:
            if not manual:
                return []
            for vector in self.registry.vectors_for(self.current_service_id, self.current_stage):
                if vector.note_only or not vector.skeleton.strip():
                    continue
                candidates.append(
                    CompletionCandidate(
                        label=(
                            f"[向量 · {STAGE_SHORT.get(vector.stage, vector.stage)}] "
                            f"{vector.name} — {one_line(vector.skeleton, 46)}"
                        ),
                        insert_text=vector.skeleton,
                        kind="vector",
                        placeholder_names=tuple(vector.placeholder_names),
                        detail=vector.description,
                        source_id=vector.id,
                    )
                )
            for preset in self.registry.templates_for_completion(
                self.current_service_id, self.current_stage
            ):
                candidates.append(
                    CompletionCandidate(
                        label=(
                            f"[模板 · {STAGE_SHORT.get(preset.stage, preset.stage)}] "
                            f"{preset.name} — {one_line(preset.skeleton, 46)}"
                        ),
                        insert_text=preset.skeleton,
                        kind="template",
                        placeholder_names=tuple(preset.placeholder_names),
                        detail=preset.description,
                        source_id=preset.id,
                    )
                )
            return candidates[:12]
        seen: set[tuple[str, str]] = set()
        for vector in self.registry.vectors_for(self.current_service_id, self.current_stage):
            if vector.note_only or not vector.skeleton.strip():
                continue
            if not self._command_matches(search, vector):
                continue
            key = ("vector", vector.id)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(
                CompletionCandidate(
                    label=f"[向量] {vector.name} — {one_line(vector.skeleton, 48)}",
                    insert_text=vector.skeleton,
                    kind="vector",
                    placeholder_names=tuple(vector.placeholder_names),
                    detail=vector.description,
                    source_id=vector.id,
                )
            )
        for preset in self.registry.templates_for_completion(
            self.current_service_id, self.current_stage
        ):
            if not self._command_matches(search, preset):
                continue
            key = ("template", preset.id)
            if key in seen:
                continue
            seen.add(key)
            candidates.append(
                CompletionCandidate(
                    label=f"[模板] {preset.name} — {one_line(preset.skeleton, 48)}",
                    insert_text=preset.skeleton,
                    kind="template",
                    placeholder_names=tuple(preset.placeholder_names),
                    detail=preset.description,
                    source_id=preset.id,
                )
            )
            if len(candidates) >= 10:
                break
        if len(candidates) < 12 and re.fullmatch(r"[A-Z][A-Z0-9_]*", search):
            for candidate in self._placeholder_candidates(search, limit=12 - len(candidates)):
                key = ("placeholder", candidate.source_id)
                if key not in seen:
                    seen.add(key)
                    candidates.append(candidate)
        return candidates[:12]

    def trigger_completion(self, cursor_offset: int, manual: bool = False) -> bool:
        """Compute completion candidates; returns True when the popup should show."""
        try:
            mode, token, start, end = self._completion_context(cursor_offset)
            candidates = self._build_completion_candidates(mode, token, manual)
            if not candidates:
                self.hide_completion()
                return False
            self.completion_candidates = candidates
            self.completion_mode = mode
            self.completion_span = (start, end)
            self.completion_open = True
            return True
        except Exception:
            self.hide_completion()
            return False

    def hide_completion(self) -> None:
        self.completion_open = False
        self.completion_candidates = []
        self.completion_span = None

    def accept_completion(self, index: int = 0) -> CompletionCandidate | None:
        if not self.completion_open or not self.completion_candidates:
            return None
        if index < 0 or index >= len(self.completion_candidates):
            self.hide_completion()
            return None
        candidate = self.completion_candidates[index]
        start, end = self.completion_span or (len(self.working_text), len(self.working_text))
        self.hide_completion()
        text = self.working_text
        self.working_text = text[:start] + candidate.insert_text + text[end:]
        step: ChainStep | None = None
        if candidate.kind in ("vector", "template"):
            preset = self.registry.resolve(candidate.source_id)
            if preset is not None:
                step = ChainStep(
                    uid=self.next_step_uid(),
                    item_id=preset.id,
                    kind=candidate.kind,
                    name=preset.name,
                    category=preset.category,
                    stage=preset.stage,
                    service_scope=preset.service_scope,
                    skeleton=preset.skeleton,
                    placeholder_names=tuple(preset.placeholder_names),
                    inserted_text=preset.skeleton,
                    inserted_offset=start,
                    separator_before="",
                )
                self.chain.append(step)
                self.placeholder_priority = tuple(preset.placeholder_names) or tuple(
                    find_placeholder_names(preset.skeleton)
                )
        else:
            self.placeholder_priority = tuple(find_placeholder_names(candidate.insert_text))
        self._placeholder_index = 0
        spans = self.find_placeholders()
        if spans:
            self.pending_selection = (spans[0].start, spans[0].end)
            self._placeholder_index = 0
        else:
            self.cursor_to_end()
        self._refresh_report()
        self._refresh_preview()
        if step is not None:
            step.snapshot = self.last_preview
        return candidate

    # ------------------------------------------------------------------
    # Encoder / format helpers
    # ------------------------------------------------------------------
    def load_encoder_source_from_input(self) -> None:
        self.encoder_source = self.working_text

    def set_encoder_op(self, op_id: str) -> None:
        self.encoder_op = op_id
        self.encoder_operation_changed()

    def run_encoder(self, op_id: str | None = None) -> None:
        op = op_id or self.encoder_op
        label = OPERATION_LABELS.get(op, op)
        try:
            result = apply_operation(op, self.encoder_source)
            ok = True
        except ValueError as exc:
            result = f"⚠ {exc}"
            ok = False
        self.encoder_last_result = result
        self.encoder_last_ok = ok
        self.encoder_last_op = op
        self.encoder_output = result
        if ok:
            note = "结果为空" if not result.strip() else "仅本地处理，未发送任何数据"
            self.encoder_status = f"{label} · 完成 · {note}"
        else:
            self.encoder_status = f"{label} · 输入有误，请检查后重试"

    def encoder_operation_changed(self) -> None:
        if self.encoder_follow:
            self.load_encoder_source_from_input()
        self.run_encoder()

    def on_encoder_source_changed(self, text: str) -> None:
        self.encoder_follow = False
        self.encoder_source = text
        self.run_encoder()

    def insert_encoder_into_input(self, cursor_offset: int | None = None) -> None:
        result = self.encoder_last_result
        if not result or not result.strip() or not self.encoder_last_ok:
            self.copy_feedback = "没有可插入的结果（请先完成一次有效转换）"
            return
        self.hide_completion()
        if cursor_offset is None:
            cursor_offset = self.pending_cursor if self.pending_cursor is not None else len(self.working_text)
        cursor_offset = max(0, min(cursor_offset, len(self.working_text)))
        self.working_text = (
            self.working_text[:cursor_offset] + result + self.working_text[cursor_offset:]
        )
        self.pending_cursor = cursor_offset + len(result)
        self.pending_selection = None
        self.copy_feedback = "编码/格式结果已插入输入区（未发送）"
        self._refresh_preview()

    def insert_encoder_into_preview(self) -> None:
        result = self.encoder_last_result
        if not result or not result.strip() or not self.encoder_last_ok:
            self.copy_feedback = "没有可插入的结果（请先完成一次有效转换）"
            return
        self.aux_text = result
        self.aux_label = OPERATION_LABELS.get(self.encoder_last_op, self.encoder_last_op)
        self.copy_feedback = "编码/格式结果已加入预览辅助输出（未发送）"
        self._refresh_preview()

    def clear_aux_output(self) -> None:
        self.aux_text = ""
        self.aux_label = ""
        self.copy_feedback = "已清除预览辅助输出"
        self._refresh_preview()

    # ------------------------------------------------------------------
    # Search & slash commands
    # ------------------------------------------------------------------
    def set_search(self, query: str) -> None:
        self.search_query = query
        self.hide_completion()

    def execute_command(self, raw: str) -> str:
        """Execute one slash command; returns '', 'help' or 'quit'."""
        command = raw.strip()
        if not command:
            return ""
        if not command.startswith("/"):
            self.notify("快捷命令以 / 开头；输入 /help 查看示例。", "warning", 3)
            return ""
        parts = command[1:].split(maxsplit=1)
        name = parts[0].lower() if parts else ""
        arg = parts[1].strip() if len(parts) > 1 else ""
        if name == "service":
            self.switch_service(arg)
        elif name == "stage":
            if arg in STAGES:
                self.set_stage(arg)
            else:
                self.notify(
                    f"未知阶段：{arg}；可选：{'、'.join(STAGES)}", "warning", 4
                )
        elif name == "echo":
            if arg in ECHO_MODES:
                self.set_echo_mode(arg)
            else:
                self.notify(
                    f"未知回显方式：{arg}；可选：{'、'.join(ECHO_MODE_ORDER)}", "warning", 4
                )
        elif name == "apply":
            preset = self.registry.resolve(arg)
            if preset is None:
                self.notify(f"未找到预设：{arg}", "warning", 3)
                return ""
            if arg in self.registry.vectors:
                self.apply_vector(arg)
            elif arg in self.registry.echoes:
                self.apply_echo_preset(arg)
            elif arg in self.registry.poststage:
                self.apply_poststage(arg)
            elif arg in self.registry.templates:
                self.apply_template(arg)
        elif name == "search":
            self.set_search(arg)
        elif name == "copy":
            self.copy_preview()
        elif name == "clear":
            self.clear_all()
        elif name == "help":
            return "help"
        elif name in ("quit", "exit"):
            return "quit"
        else:
            self.notify(f"未知命令：/{name}。输入 /help 查看帮助。", "warning", 3)
        return ""
