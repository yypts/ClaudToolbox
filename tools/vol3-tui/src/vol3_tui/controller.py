"""UI-independent workbench controller and view models for vol3-tui."""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .config import (
    ENGINE_VOL2,
    ENGINE_VOL3,
    AppConfig,
    ConfigError,
    normalize_symbol_dirs,
    save_config,
)
from .exporters import ExportCancelled, ExportError, export_table, suggest_export_path
from .plugin_catalog import (
    PluginInfo,
    available_categories,
    filter_plugins,
    quick_label,
    quick_plugins_for,
)
from .presets import DEFAULT_PRESET_FILENAME, PresetError, PresetStore
from .symbol_manager import (
    OsDetection,
    SymbolManager,
    SymbolStatus,
    detect_os,
    human_size,
)
from .vol2_service import (
    Volatility2Error,
    Volatility2Service,
    build_plugin_infos,
    normalize_vol2_global_options,
    quick_plugins_for_vol2,
    vol2_advanced_specs,
)
from .volatility_service import (
    ParameterError,
    ParameterSpec,
    PluginFailure,
    TableData,
    VolatilityService,
    format_cell,
    parameter_initial_value,
    parse_form_values,
)
from .workers import PluginJob, WorkerEvent

DEFAULT_PAGE_SIZE = 500
MAX_CELL_CHARACTERS = 300
MAX_CELL_LINES = 6

HELP_TEXT = (
    "vol3-tui 使用帮助\n\n"
    "• F5 / 运行：打开所选插件的参数表单并启动后台子进程。\n"
    "• F6 / 取消：终止正在运行的插件子进程。\n"
    "• F2 / 导出：把当前结果导出为 CSV 或 JSON（后台写入，可取消）。\n"
    "• F4 / Ctrl+C：复制结果表格中当前单元格。\n"
    "• Ctrl+F：过滤结果；Alt+←/→ 翻页；点击表头排序。\n"
    "• F7：聚焦引擎选择；F8：切换本次会话的符号下载模式；F9：编辑符号目录。\n\n"
    "安全边界：镜像仅以只读方式读取；插件在隔离子进程中运行；"
    "导出文件仅写入你确认的路径；不会执行镜像中的代码。\n"
    "仅限已获授权的内存取证与安全分析。"
)


def _short_text(text: str, width: int) -> str:
    text = text.replace("\n", " ")
    return text if len(text) <= width else text[: width - 1] + "…"


class ResultsModel:
    """Filter/sort/paginate a TableData without any GUI dependency."""

    def __init__(self, page_size: int = DEFAULT_PAGE_SIZE) -> None:
        self.page_size = max(1, int(page_size))
        self.table: TableData | None = None
        self.title = "结果"
        self.query = ""
        self.sort_column: int | None = None
        self.sort_reverse = False
        self.page = 0
        self.filtered_rows: list[tuple[int, list[Any]]] = []
        self.displayed_rows: list[tuple[int, list[Any]]] = []
        self.highlighted_row: int | None = None

    @property
    def has_filter(self) -> bool:
        return bool(self.query)

    @property
    def total_count(self) -> int:
        return self.table.row_count if self.table is not None else 0

    @property
    def filtered_count(self) -> int:
        return len(self.filtered_rows)

    @property
    def page_count(self) -> int:
        count = len(self.filtered_rows)
        return max(1, (count + self.page_size - 1) // self.page_size)

    @property
    def page_info(self) -> str:
        return f"{self.page + 1}/{self.page_count}"

    def clear(self) -> None:
        self.table = None
        self.title = "结果"
        self.query = ""
        self.sort_column = None
        self.sort_reverse = False
        self.page = 0
        self.filtered_rows = []
        self.displayed_rows = []
        self.highlighted_row = None

    def set_table(self, data: TableData, *, title: str = "结果") -> None:
        self.table = data
        self.title = title
        self.query = ""
        self.sort_column = None
        self.sort_reverse = False
        self.page = 0
        self.highlighted_row = None
        self._render_view()

    def set_query(self, query: str) -> bool:
        query = query.strip()
        if query == self.query:
            return False
        self.query = query
        self.page = 0
        self._render_view()
        return True

    def toggle_sort(self, column: int) -> None:
        if self.table is None:
            return
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = False
        self.page = 0
        self._render_view()

    def _visible(self, row: Sequence[Any]) -> bool:
        if not self.query:
            return True
        needle = self.query.casefold()
        return any(needle in format_cell(value).casefold() for value in row)

    @staticmethod
    def _sort_key(value: Any) -> tuple[int, float, str]:
        if value is None:
            return (0, 0.0, "")
        if isinstance(value, bool):
            return (1, float(value), "")
        if isinstance(value, (int, float)):
            return (1, float(value), "")
        return (2, 0.0, format_cell(value).casefold())

    def _sorted_rows(self, rows: list[tuple[int, list[Any]]]) -> list[tuple[int, list[Any]]]:
        if self.sort_column is None or self.sort_column < 0:
            return rows
        column = self.sort_column
        return sorted(
            rows,
            key=lambda item: self._sort_key(item[1][column] if column < len(item[1]) else None),
            reverse=self.sort_reverse,
        )

    def _render_view(self) -> None:
        if self.table is None or not self.table.columns:
            self.page = 0
            self.filtered_rows = []
            self.displayed_rows = []
            return
        indexed = list(enumerate(self.table.rows))
        filtered = [(index, row) for index, row in indexed if self._visible(row)]
        filtered = self._sorted_rows(filtered)
        self.filtered_rows = filtered
        page_count = max(1, (len(filtered) + self.page_size - 1) // self.page_size)
        self.page = max(0, min(self.page, page_count - 1))
        start = self.page * self.page_size
        self.displayed_rows = filtered[start : start + self.page_size]
        self.highlighted_row = 0 if self.displayed_rows else None

    def next_page(self) -> bool:
        target = min(self.page + 1, self.page_count - 1)
        if target == self.page:
            return False
        self.page = target
        self._render_view()
        return True

    def previous_page(self) -> bool:
        target = max(0, self.page - 1)
        if target == self.page:
            return False
        self.page = target
        self._render_view()
        return True

    def count_text(self) -> str:
        if self.table is None or not self.table.columns:
            return "等待运行插件"
        total = self.table.row_count
        summary = f"匹配 {len(self.filtered_rows)} / 共 {total} 行" if self.query else f"共 {total} 行"
        if self.page_count > 1:
            start = self.page * self.page_size
            shown_end = start + len(self.displayed_rows)
            summary += f" · 显示 {start + 1}–{shown_end} 行"
        return summary

    def headers(self) -> list[str]:
        if self.table is None:
            return []
        headers = []
        for index, column in enumerate(self.table.columns):
            header = format_cell(column)
            if self.sort_column == index:
                header += " ▼" if self.sort_reverse else " ▲"
            headers.append(header)
        return headers

    @staticmethod
    def cell_text(value: Any) -> str:
        text = format_cell(value, max_length=MAX_CELL_CHARACTERS, multiline=True)
        lines = text.split("\n")
        if len(lines) > MAX_CELL_LINES:
            text = "\n".join(lines[:MAX_CELL_LINES]) + "…"
        return text

    def row_display_texts(self, display_index: int) -> list[str]:
        if not (0 <= display_index < len(self.displayed_rows)):
            return []
        _source, row = self.displayed_rows[display_index]
        return [self.cell_text(value) for value in row]

    def copy_cell(self, display_row: int, column: int) -> tuple[str, str] | None:
        if self.table is None or not (0 <= display_row < len(self.displayed_rows)):
            return None
        if not (0 <= column < len(self.table.columns)):
            return None
        _source, row = self.displayed_rows[display_row]
        if column >= len(row):
            return None
        return (
            self.table.columns[column],
            format_cell(row[column], multiline=True),
        )

    def details_for(self, display_row: int) -> tuple[str, str]:
        if self.table is None or not (0 <= display_row < len(self.displayed_rows)):
            return "行详情", "选择一行查看完整字段。"
        source_index, row = self.displayed_rows[display_row]
        self.highlighted_row = display_row
        title = f"行详情 · 第 {source_index + 1} 行"
        parts = []
        for column, value in zip(self.table.columns, row):
            parts.append(f"{column}\n{format_cell(value, multiline=True)}\n")
        return title, "\n".join(parts) if parts else "此行没有可显示的字段。"

    def table_for_export(self, filtered_only: bool) -> TableData:
        if self.table is None:
            return TableData.empty()
        if filtered_only and self.query:
            rows = [row for _index, row in self.filtered_rows]
        elif self.sort_column is not None:
            rows = [row for _index, row in self._sorted_rows(list(enumerate(self.table.rows)))]
        else:
            rows = [row for row in self.table.rows]
        return TableData(columns=list(self.table.columns), rows=[list(row) for row in rows])


class Vol3Controller:
    """State and actions behind the vol3-tui GUI."""

    def __init__(
        self,
        *,
        image_path: Path | str,
        config: AppConfig,
        config_path: Path | str,
        startup_warnings: Sequence[str] = (),
        download_symbols: bool | None = None,
    ) -> None:
        self.image_path = Path(image_path).expanduser().absolute()
        self.config = config
        self.config_path = Path(config_path).expanduser()
        self.startup_warnings = list(startup_warnings)
        self.preset_store: PresetStore | None = None
        self._preset_warning = ""
        try:
            self.preset_store = PresetStore(self.config_path.parent / DEFAULT_PRESET_FILENAME)
        except PresetError as exc:
            self._preset_warning = f"参数预设不可用: {exc}"
        self.download_symbols = self.config.download_symbols if download_symbols is None else bool(download_symbols)
        self.config.symbol_dirs = normalize_symbol_dirs(self.config.symbol_dirs)
        self.config.last_image = str(self.image_path)
        self.service = VolatilityService()
        self.symbol_manager = SymbolManager(self.config.symbol_dirs)
        self.engine = self.config.engine if self.config.engine in (ENGINE_VOL3, ENGINE_VOL2) else ENGINE_VOL3
        self.vol2_service: Volatility2Service | None = None
        self.vol2_version = ""
        self.vol2_profiles: list[str] = []
        self.vol2_global_options: dict[str, Any] = {}
        self.bootstrap_in_progress = False
        self.bootstrap_ready = False
        self.load_error: str | None = None
        self.detection = OsDetection()
        self.symbol_status: SymbolStatus | None = None
        self.image_size = 0
        self.plugins: list[PluginInfo] = []
        self.plugins_by_key: dict[str, PluginInfo] = {}
        self.current_plugin: PluginInfo | None = None
        self.current_table: TableData | None = None
        self.current_job: PluginJob | None = None
        self.job_running = False
        self.job_info: PluginInfo | None = None
        self.job_started_at = 0.0
        self.export_running = False
        self.export_cancel_event: threading.Event | None = None
        self.export_progress: tuple[int, int] = (0, 0)
        self.results = ResultsModel()
        self.logs: list[tuple[str, str]] = []
        self.progress_percent = 0.0
        self.progress_message = "初始化…"
        self.details_title = "行详情"
        self.details_body = "选择一行查看完整字段。"
        self.feedback = "就绪"
        self.image_info_text = ""
        self.plugin_filter = ""
        self.category = "all"
        self.all_plugins_filtered: list[PluginInfo] = []
        self.quick_plugins_shown: list[PluginInfo] = []
        self.image_info_error: str | None = None
        self.image_loading = True
        self.current_vol2_profile_value = self.config.vol2_profile
        self.show_logs = bool(self.config.show_logs)

    # ------------------------------------------------------------------ logs
    def log(self, level: str, message: str) -> None:
        self.logs.append((level, message))

    def log_text(self) -> str:
        lines = []
        for level, message in self.logs[-3000:]:
            lines.append(f"[{level.upper():7}] {message}")
        return "\n".join(lines)

    def notify(self, message: str) -> None:
        self.feedback = message

    # --------------------------------------------------------------- helpers
    def engine_label(self) -> str:
        if self.engine == ENGINE_VOL2:
            suffix = f" {self.vol2_version}" if self.vol2_version else ""
            return f"Volatility 2{suffix}"
        return "Volatility 3"

    def current_vol2_profile(self) -> str:
        return self.current_vol2_profile_value.strip()

    def set_vol2_profile(self, value: str) -> None:
        self.current_vol2_profile_value = value
        self.config.vol2_profile = value.strip()
        if self.vol2_service is not None:
            self.vol2_service.profile = value.strip()
        if self.engine == ENGINE_VOL2 and self.bootstrap_ready:
            self.refresh_image_info()
            self._populate_quick_plugins()

    def vol2_profile_os(self) -> str:
        profile = self.current_vol2_profile().lower()
        if profile.startswith("win"):
            return "windows"
        if profile.startswith("linux"):
            return "linux"
        if profile.startswith("mac"):
            return "mac"
        if self.detection.os in ("windows", "linux", "mac"):
            return self.detection.os
        return "unknown"

    def vol2_profile_known(self, profile: str) -> bool:
        return not (profile and self.vol2_profiles and profile not in self.vol2_profiles)

    def vol2_runtime_label(self) -> str:
        service = self.vol2_service
        if service is None:
            return ""
        return "内置 Linux x86_64" if service.using_bundled else "外部 Vol2 命令"

    def save_config(self, *, silent: bool = False) -> None:
        try:
            save_config(self.config_path, self.config)
        except ConfigError as exc:
            if not silent:
                self.log("warning", str(exc))
                self.notify(str(exc))

    @staticmethod
    def plugin_summary(plugin: PluginInfo) -> str:
        label = quick_label(plugin)
        if label:
            return label
        description = plugin.description.strip()
        if len(description) > 64:
            description = description[:63].rstrip() + "…"
        return description or plugin.category

    def plugin_display(self, plugin: PluginInfo) -> str:
        return f"{plugin.shortcut} — {self.plugin_summary(plugin)}"

    def current_plugin_label(self) -> str:
        plugin = self.current_plugin
        if plugin is None:
            return "未选择插件"
        label = quick_label(plugin)
        extra = f"  {label}" if label else ""
        return f"{plugin.shortcut}{extra}  [{plugin.os_label}]"

    # ------------------------------------------------------------- image info
    def refresh_image_info(self) -> None:
        if self.engine == ENGINE_VOL2:
            if not self.bootstrap_ready:
                return
            profile = self.current_vol2_profile()
            self.image_info_text = self._format_image_info(
                image_path=self.image_path, size=self.image_size, detection=self.detection,
                plugin_count=len(self.plugins), engine=ENGINE_VOL2, engine_version=self.vol2_version,
                profile=profile, profile_known=self.vol2_profile_known(profile),
                runtime_label=self.vol2_runtime_label(), advanced_count=len(self.vol2_global_options),
            )
            return
        if self.symbol_status is None:
            return
        self.image_info_text = self._format_image_info(
            image_path=self.image_path, size=self.image_size, detection=self.detection,
            status=self.symbol_status, plugin_count=len(self.plugins), engine=ENGINE_VOL3,
            download_symbols=self.download_symbols,
        )

    def show_image_loading(self) -> None:
        self.image_loading = True
        self.image_info_error = None
        self.image_info_text = (
            f"镜像\n{self.image_path}\n引擎  {self.engine_label()}\n正在读取镜像信息并加载插件…"
        )

    def show_image_error(self, message: str) -> None:
        self.image_loading = False
        self.image_info_error = message
        self.image_info_text = (
            f"镜像\n引擎  {self.engine_label()}\n镜像信息不可用\n{message}"
        )

    def _format_image_info(self, **kw: Any) -> str:
        lines = [
            "镜像",
            str(kw["image_path"]),
            f"大小  {human_size(kw['size'])} · 格式 {kw['detection'].image_format}",
        ]
        if kw["engine"] == ENGINE_VOL2:
            engine_label = "Volatility 2"
            if kw.get("engine_version"):
                engine_label += f" {kw['engine_version']}"
            lines.append(f"引擎  {engine_label}")
            profile = kw.get("profile", "")
            if profile:
                profile_text = profile if kw.get("profile_known", True) else f"{profile}（未在内置列表）"
            else:
                profile_text = "未设置（例如 Win7SP1x64）"
            lines.append(f"Profile  {profile_text}")
            if kw.get("runtime_label"):
                lines.append(f"运行时  {kw['runtime_label']}")
            if kw.get("advanced_count"):
                lines.append(f"全局  {kw['advanced_count']} 项")
            lines.append(f"插件  已发现 {kw['plugin_count']} 个")
            return "\n".join(lines)
        detection = kw["detection"]
        lines.append("引擎  Volatility 3")
        lines.append(f"OS    {detection.label}")
        lines.append("下载  " + ("允许（仅 Windows PDB）" if kw.get("download_symbols") else "禁用（离线）"))
        status = kw.get("status")
        if status is not None:
            verified = status.has_symbols and detection.confidence == "confirmed"
            if status.has_symbols:
                label = {"linux": "Linux", "windows": "Windows", "mac": "macOS"}.get(
                    detection.os, detection.short_label
                )
                summary = (
                    f"已验证 {label} ISF 可用" if verified else f"候选 {status.os_isf_count} 个 {label} ISF"
                )
            else:
                summary = status.summary
            lines.append(f"符号  {summary}")
            lines.append(f"目录  {len(status.search_dirs)} 个搜索目录")
        lines.append(f"插件  已发现 {kw['plugin_count']} 个")
        return "\n".join(lines)

    # ------------------------------------------------------------- bootstrap
    def switch_engine(self, engine: str) -> bool:
        if engine not in (ENGINE_VOL3, ENGINE_VOL2) or engine == self.engine:
            return False
        self.engine = engine
        self.config.engine = engine
        self.vol2_service = None
        self.vol2_version = ""
        self.vol2_profiles = []
        self.symbol_status = None
        self.bootstrap_ready = False
        self.bootstrap_in_progress = True
        self.current_plugin = None
        self.current_table = None
        self.plugins_by_key = {}
        self.plugins = []
        self.quick_plugins_shown = []
        self.all_plugins_filtered = []
        self.plugin_filter = ""
        self.category = "all"
        self.load_error = None
        self.results.clear()
        self.details_title = "行详情"
        self.details_body = "选择一行查看完整字段。"
        self.progress_message = f"正在加载 {self.engine_label()}…"
        self.show_image_loading()
        self.log("info", f"切换引擎: {self.engine_label()}")
        return True

    def bootstrap(self, engine: str | None = None) -> bool:
        engine = engine or self.engine
        self.bootstrap_in_progress = True
        self.bootstrap_ready = False
        try:
            if engine == ENGINE_VOL2:
                data = self._load_vol2_bootstrap_data()
                if engine != self.engine:
                    return False
                service, plugins, failures, detection, size, version, profiles = data
                self.vol2_service = service
                self.vol2_version = version
                self.vol2_profiles = profiles
                self.plugins = plugins
                self.plugins_by_key = {plugin.key: plugin for plugin in plugins}
                self.detection = detection
                self.symbol_status = None
                self.image_size = size
                self.load_error = None
                self.bootstrap_ready = True
                self.bootstrap_in_progress = False
                service.profile = self.current_vol2_profile()
                self._refresh_categories()
                self._populate_quick_plugins()
                self._populate_all_plugins()
                self.refresh_image_info()
                self.image_loading = False
                self.progress_message = f"就绪 · 已发现 {len(plugins)} 个 Volatility 2 插件 · 按 F5"
                runtime_label = "内置 Linux x86_64 运行时" if service.using_bundled else "外部 Vol2 命令"
                self.log(
                    "success",
                    f"Volatility 2 {version} 就绪: {len(plugins)} 个可用插件，"
                    f"{len(profiles)} 个内置 profile（{runtime_label}）",
                )
                if failures:
                    shown = "; ".join(failures[:6])
                    suffix = f" 等共 {len(failures)} 条" if len(failures) > 6 else ""
                    self.log("warning", f"Volatility 2 加载警告: {shown}{suffix}")
                if not self.current_vol2_profile():
                    self.log("warning", "Volatility 2 未设置 Profile；请在左侧输入，例如 Win7SP1x64。")
                return True
            self._silence_parent_volatility_logging()
            data = self._load_bootstrap_data()
            if engine != self.engine:
                return False
            plugins, failures, detection, status, size, plugin_error = data
            self.plugins = plugins
            self.plugins_by_key = {plugin.key: plugin for plugin in plugins}
            self.detection = detection
            self.symbol_status = status
            self.image_size = size
            self.load_error = plugin_error
            self.bootstrap_ready = True
            self.bootstrap_in_progress = False
            self._refresh_categories()
            self._populate_quick_plugins()
            self._populate_all_plugins()
            self.refresh_image_info()
            self.image_loading = False
            self.progress_message = f"就绪 · 已发现 {len(plugins)} 个插件 · 从左侧选择后按 F5"
            self.log(
                "success",
                f"插件加载完成: {len(plugins)} 个可用"
                + (f"，{len(failures)} 个可选插件未加载" if failures else ""),
            )
            if plugin_error:
                self.log("error", f"插件发现失败: {plugin_error}")
            if failures:
                shown = ", ".join(failures[:8])
                suffix = f" 等共 {len(failures)} 个" if len(failures) > 8 else ""
                self.log("warning", f"未加载插件（通常是缺少可选依赖）: {shown}{suffix}")
            if detection.os == "unknown":
                self.log("warning", "未通过镜像签名识别 OS；插件执行成功后将由插件所属 OS 确认。")
            elif not status.has_symbols:
                self.log("warning", status.summary)
                self.log(
                    "info",
                    self.symbol_manager.missing_hint(
                        detection, status, download_enabled=self.download_symbols
                    ),
                )
            return True
        except Exception as exc:
            if engine != self.engine:
                return False
            return self._bootstrap_failed(exc)

    @staticmethod
    def _silence_parent_volatility_logging() -> None:
        logger = logging.getLogger("volatility3")
        logger.handlers.clear()
        logger.addHandler(logging.NullHandler())
        logger.propagate = False

    def _load_bootstrap_data(self):
        self.service.configure_symbols(self.config.symbol_dirs)
        self.service.enforce_offline()
        self.symbol_manager.set_symbol_dirs(self.config.symbol_dirs)
        size = self.image_path.stat().st_size
        detection = detect_os(self.image_path)
        status = self.symbol_manager.status(detection)
        plugin_error: str | None = None
        try:
            plugins = self.service.plugin_infos()
            failures = self.service.load_failures()
        except Exception as exc:
            plugins = []
            failures = []
            plugin_error = f"{type(exc).__name__}: {exc}"
        return plugins, failures, detection, status, size, plugin_error

    def _load_vol2_bootstrap_data(self):
        service = Volatility2Service(
            command=self.config.vol2_command,
            python=self.config.vol2_python,
            path=self.config.vol2_path,
            profile=self.config.vol2_profile,
        )
        size = self.image_path.stat().st_size
        detection = detect_os(self.image_path)
        catalog = service.load_catalog()
        plugins = build_plugin_infos({plugin.name: plugin.description for plugin in catalog.plugins})
        return (
            service, plugins, list(catalog.failures), detection,
            size, catalog.version, list(catalog.profiles),
        )

    def _bootstrap_failed(self, exc: BaseException) -> bool:
        self.bootstrap_ready = False
        self.bootstrap_in_progress = False
        text = str(exc).strip() or f"{type(exc).__name__}"
        if not isinstance(exc, Volatility2Error):
            text = f"{type(exc).__name__}: {exc}"
        self.load_error = text
        self.log("error", f"初始化失败: {text}")
        detail = getattr(exc, "detail", "")
        if detail:
            self.log("debug", str(detail))
        self.show_image_error(text)
        self.progress_message = "初始化失败"
        return False

    # --------------------------------------------------------- plugin browsing
    def _refresh_categories(self) -> None:
        categories = available_categories(self.plugins)
        if self.category not in {"all", *categories}:
            self.category = "all"

    def category_options(self) -> list[str]:
        return ["all", *available_categories(self.plugins)]

    def _populate_quick_plugins(self) -> None:
        if self.engine == ENGINE_VOL2:
            quick_os = self.vol2_profile_os()
            entries = quick_plugins_for_vol2(self.plugins, quick_os)
        else:
            quick_os = self.detection.os
            entries = quick_plugins_for(self.plugins, quick_os)
        self.quick_plugins_shown = entries

    def quick_labels(self) -> list[str]:
        unknown_os = (
            self.vol2_profile_os() if self.engine == ENGINE_VOL2 else self.detection.os
        ) not in ("windows", "linux", "mac")
        labels = []
        for plugin in self.quick_plugins_shown:
            label = self.plugin_summary(plugin)
            labels.append(
                f"{plugin.os_label} · {plugin.shortcut} — {label}" if unknown_os else f"{plugin.shortcut} — {label}"
            )
        return labels

    def quick_plugin_at(self, index: int) -> PluginInfo | None:
        if 0 <= index < len(self.quick_plugins_shown):
            return self.quick_plugins_shown[index]
        return None

    def _populate_all_plugins(self) -> None:
        category = self.category if self.category != "all" else None
        self.all_plugins_filtered = filter_plugins(self.plugins, self.plugin_filter, category)

    def set_plugin_filter(self, query: str) -> None:
        self.plugin_filter = query
        if self.bootstrap_ready:
            self._populate_all_plugins()

    def set_category(self, category: str) -> None:
        self.category = category or "all"
        if self.bootstrap_ready:
            self._populate_all_plugins()

    def all_labels(self) -> list[str]:
        return [self.plugin_display(plugin) for plugin in self.all_plugins_filtered]

    def all_plugin_at(self, index: int) -> PluginInfo | None:
        if 0 <= index < len(self.all_plugins_filtered):
            return self.all_plugins_filtered[index]
        return None

    # -------------------------------------------------------------- plugins
    def select_plugin(self, plugin: PluginInfo | None) -> None:
        if plugin is not None:
            self.current_plugin = plugin

    def plugin_specs(self, plugin: PluginInfo) -> list[ParameterSpec]:
        if self.engine == ENGINE_VOL2:
            if self.vol2_service is None:
                raise RuntimeError("Volatility 2 服务尚未初始化。")
            return self.vol2_service.parameter_specs(plugin.key)
        return self.service.parameter_specs(plugin.key)

    @staticmethod
    def initial_text(spec: ParameterSpec) -> str:
        value = parameter_initial_value(spec)
        if isinstance(value, (list, tuple)):
            return ", ".join(str(item) for item in value)
        if value is None:
            return ""
        return str(value)

    @staticmethod
    def parse_params(specs: Sequence[ParameterSpec], raw: dict[str, Any]) -> dict[str, Any]:
        return parse_form_values(specs, raw)

    # --------------------------------------------------------------- presets
    def presets_enabled(self, plugin: PluginInfo | None, specs: Sequence[ParameterSpec]) -> bool:
        return self.preset_store is not None and plugin is not None and bool(specs) and bool(self.engine)

    def preset_names(self, plugin: PluginInfo | None) -> list[str]:
        if self.preset_store is None or plugin is None:
            return []
        return self.preset_store.names(self.engine, plugin.key)

    def preset_load(self, plugin: PluginInfo, name: str) -> dict[str, Any] | None:
        if self.preset_store is None:
            return None
        return self.preset_store.load(self.engine, plugin.key, name)

    def preset_save(self, plugin: PluginInfo, name: str, raw: dict[str, Any]) -> str:
        if self.preset_store is None:
            raise PresetError("预设不可用")
        return self.preset_store.save(self.engine, plugin.key, name, raw)

    def preset_delete(self, plugin: PluginInfo, name: str) -> bool:
        if self.preset_store is None:
            return False
        return self.preset_store.delete(self.engine, plugin.key, name)

    # ---------------------------------------------------------- vol2 options
    def vol2_advanced_specs(self) -> list[ParameterSpec]:
        return vol2_advanced_specs(self.vol2_global_options)

    def apply_vol2_advanced(self, raw: dict[str, Any] | None) -> bool:
        if raw is None:
            return False
        try:
            normalized = normalize_vol2_global_options(raw)
        except Volatility2Error as exc:
            self.log("error", f"Vol2 全局选项无效: {exc}")
            self.notify(str(exc))
            return False
        self.vol2_global_options = normalized
        if normalized:
            shown = ", ".join(f"{name}={value}" for name, value in normalized.items())
            self.log("info", f"Vol2 全局选项已更新（仅本次会话）: {shown}")
            self.notify(f"已启用 {len(normalized)} 项 Vol2 全局选项（仅本次会话）。")
        else:
            self.log("info", "Vol2 全局选项已清空（仅本次会话）")
            self.notify("Vol2 全局选项已清空。")
        self.refresh_image_info()
        return True

    # ------------------------------------------------------------ job flow
    def start_job(self, plugin: PluginInfo, params: dict[str, Any]) -> PluginJob | None:
        if self.engine == ENGINE_VOL2 and self.vol2_service is None:
            self.notify("Volatility 2 尚未初始化，请先重新加载引擎。")
            return None
        self.current_plugin = plugin
        self.current_table = None
        self.results.clear()
        self.details_title = "行详情"
        self.details_body = "选择一行查看完整字段。"
        self.progress_percent = 0.0
        self.progress_message = "启动插件子进程…"
        self.current_job = None
        self.job_info = plugin
        self.job_started_at = time.monotonic()
        self.job_running = True
        export_dir = self.config.export_dir_path()
        try:
            if self.image_path.parent == export_dir.expanduser().absolute():
                self.log("warning", "导出目录与镜像目录相同；请确认你明确希望在此写入插件文件产物。")
        except Exception:
            pass
        vol2_argv: tuple[str, ...] = ()
        vol2_profile = ""
        vol2_options: dict[str, Any] = {}
        if self.engine == ENGINE_VOL2 and self.vol2_service is not None:
            vol2_argv = self.vol2_service.base_argv
            vol2_profile = self.current_vol2_profile()
            vol2_options = dict(self.vol2_global_options)
            self.vol2_service.profile = vol2_profile
        job = PluginJob(
            image_path=self.image_path,
            plugin_name=plugin.key,
            parameters=params,
            symbol_dirs=self.config.symbol_dirs if self.engine == ENGINE_VOL3 else (),
            output_dir=export_dir,
            download_symbols=self.download_symbols if self.engine == ENGINE_VOL3 else False,
            engine=self.engine,
            vol2_argv=vol2_argv,
            vol2_profile=vol2_profile,
            vol2_global_options=vol2_options,
        )
        try:
            job.start()
        except Exception as exc:
            self.current_job = None
            self.job_running = False
            self.job_info = None
            message = f"无法启动插件进程: {exc}"
            self.log("error", message)
            self.notify(message)
            self.progress_message = "启动失败"
            self.set_details_message("启动失败", message)
            return None
        self.current_job = job
        if self.engine == ENGINE_VOL2:
            self.notify(
                f"运行 Volatility 2 插件 {plugin.shortcut}"
                f"（profile={vol2_profile or '未设置'}）…"
            )
            self.log(
                "info",
                f"运行 Volatility 2 插件 {plugin.shortcut}"
                f"（后台子进程，profile={vol2_profile or '未设置'}）",
            )
        else:
            self.notify(f"运行插件 {plugin.shortcut}…")
            self.log("info", f"运行插件 {plugin.shortcut}（后台子进程）")
        self.log("info", f"  参数: {params}")
        if vol2_options:
            self.log("info", f"  Vol2 全局选项: {vol2_options}")
        return job

    def handle_event(self, job: PluginJob, plugin: PluginInfo, event: WorkerEvent) -> bool:
        """Apply one worker event; returns True if an async symbol refresh is needed."""
        if self.current_job is not job:
            return False
        if event.kind == "progress":
            self.progress_percent = event.percent or 0.0
            self.progress_message = event.message
        elif event.kind == "log":
            self.log("volatility", event.message)
        elif event.kind == "result":
            return self._handle_job_result(plugin, event.data)
        elif event.kind == "error":
            self._handle_job_error(plugin, event.data)
        elif event.kind == "cancelled":
            self.progress_message = f"已取消 · {plugin.shortcut}"
            self.log("warning", f"插件 {plugin.shortcut} 已取消")
            self.set_details_message("任务已取消", "插件任务已被终止，没有产生新结果。")
            self.notify(f"{plugin.shortcut} 已取消。")
        return False

    def _handle_job_result(self, plugin: PluginInfo, data: object) -> bool:
        elapsed = max(0.0, time.monotonic() - self.job_started_at)
        if not isinstance(data, TableData):
            self._handle_job_error(plugin, PluginFailure("插件进程返回了无法识别的结果对象。"))
            return False
        self.current_table = data
        self.results.set_table(data, title=f"结果 · {plugin.shortcut}")
        self.notify(f"{plugin.shortcut} 完成：{data.row_count} 行（{elapsed:.1f}s）")
        self.log(
            "success",
            f"{plugin.shortcut} 完成: {data.row_count} 行，{len(data.columns)} 列，"
            f"{elapsed:.1f} 秒" + ("（Volatility 2）" if self.engine == ENGINE_VOL2 else ""),
        )
        if data.row_count == 0:
            self.log(
                "warning",
                "插件未返回任何行；请确认镜像、Vol2 Profile 与参数。"
                if self.engine == ENGINE_VOL2
                else "插件未返回任何行；请确认镜像、符号表与参数。",
            )
        self.progress_percent = 100.0
        self.progress_message = f"完成 · {data.row_count} 行"
        if self.results.displayed_rows:
            self.details_title, self.details_body = self.results.details_for(0)
        need_symbols = False
        if self.engine == ENGINE_VOL3:
            self._confirm_os_from_plugin(plugin)
            need_symbols = self.download_symbols
        return need_symbols

    def _handle_job_error(self, plugin: PluginInfo, data: object) -> None:
        failure = data if isinstance(data, PluginFailure) else PluginFailure(str(data))
        self.log("error", f"{plugin.shortcut} 失败: {failure.message}")
        if failure.detail:
            self.log("debug", failure.detail.rstrip())
        self.set_details_message("运行失败", failure.message)
        self.progress_message = f"失败 · {plugin.shortcut}"
        self.notify(failure.message.splitlines()[0])
        if failure.needs_symbols and self.engine == ENGINE_VOL3:
            self.log(
                "info",
                self.symbol_manager.missing_hint(
                    self.detection, self.symbol_status, download_enabled=self.download_symbols
                ),
            )

    def handle_job_crash(self, job: PluginJob, exc: BaseException) -> None:
        if self.current_job is not job:
            return
        message = f"后台任务异常: {type(exc).__name__}: {exc}"
        self.log("error", message)
        self.progress_message = "后台任务异常"
        self.notify(message)
        self.set_details_message("后台任务异常", message)

    def finish_job(self, job: PluginJob) -> None:
        if self.current_job is not job:
            return
        self.current_job = None
        self.job_running = False
        self.job_info = None

    def cancel_job(self) -> bool:
        job = self.current_job
        if job is None or not self.job_running:
            self.notify("当前没有正在运行的插件任务。")
            return False
        if job.cancel_requested:
            return False
        self.log("warning", f"正在取消 {job.plugin_name}…")
        self.progress_message = "正在取消，终止子进程…"
        job.cancel()
        return True

    def _confirm_os_from_plugin(self, plugin: PluginInfo) -> None:
        if self.engine != ENGINE_VOL3:
            return
        if plugin.os not in ("windows", "linux", "mac"):
            return
        previous = self.detection
        if previous.os == plugin.os and previous.confidence == "confirmed":
            return
        confirmed = previous.confirmed(plugin.os, f"{plugin.shortcut} 执行成功")
        self.detection = confirmed
        self.log("info", f"OS 已由插件确认: {plugin.os_label}")
        try:
            self.symbol_status = self.symbol_manager.status(confirmed)
        except Exception:
            pass
        self.refresh_image_info()
        self._populate_quick_plugins()

    # ------------------------------------------------------------- table view
    def set_result_query(self, query: str) -> bool:
        changed = self.results.set_query(query)
        if changed and self.results.displayed_rows:
            self.details_title, self.details_body = self.results.details_for(0)
        return changed

    def toggle_result_sort(self, column: int) -> None:
        self.results.toggle_sort(column)
        if self.results.displayed_rows:
            self.details_title, self.details_body = self.results.details_for(0)
        else:
            self.details_title = "行详情"
            self.details_body = "选择一行查看完整字段。"

    def next_page(self) -> bool:
        moved = self.results.next_page()
        if moved and self.results.displayed_rows:
            self.details_title, self.details_body = self.results.details_for(0)
        return moved

    def previous_page(self) -> bool:
        moved = self.results.previous_page()
        if moved and self.results.displayed_rows:
            self.details_title, self.details_body = self.results.details_for(0)
        return moved

    def highlight_row(self, display_row: int) -> None:
        self.details_title, self.details_body = self.results.details_for(display_row)

    def set_details_message(self, title: str, message: str) -> None:
        self.details_title = title
        self.details_body = message

    def copy_cell(self, display_row: int, column: int) -> tuple[str, str] | None:
        return self.results.copy_cell(display_row, column)

    # ------------------------------------------------------------- export flow
    def export_suggestions(self) -> dict[str, str]:
        plugin = self.current_plugin
        shortcut = plugin.shortcut if plugin is not None else "results"
        export_dir = self.config.export_dir_path()
        return {
            fmt: str(suggest_export_path(export_dir, shortcut, fmt))
            for fmt in ("csv", "json")
        }

    def export_metadata(self, filtered_only: bool) -> dict[str, Any]:
        table = self.results.table_for_export(filtered_only)
        metadata: dict[str, Any] = {
            "tool": f"vol3-tui {__version__}",
            "engine": self.engine,
            "plugin": self.current_plugin.key if self.current_plugin else "",
            "image": str(self.image_path),
            "exported_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "filtered_only": filtered_only,
            "filter_text": self.results.query if filtered_only else "",
            "row_count": table.row_count,
        }
        if self.engine == ENGINE_VOL2:
            metadata["profile"] = self.current_vol2_profile()
            if self.vol2_global_options:
                metadata["vol2_global_options"] = dict(self.vol2_global_options)
        return metadata

    def run_export(
        self,
        *,
        fmt: str,
        path: str,
        filtered_only: bool,
        overwrite: bool,
        progress=None,
        cancel_event: threading.Event | None = None,
    ) -> tuple[str, str | None, str]:
        table = self.results.table_for_export(filtered_only)
        metadata = self.export_metadata(filtered_only)
        self.export_running = True
        self.export_cancel_event = cancel_event
        self.export_progress = (0, table.row_count)
        try:
            written = export_table(
                table, path, fmt, overwrite=overwrite, metadata=metadata,
                progress=progress, cancel_event=cancel_event,
            )
        except ExportCancelled:
            outcome = ("cancelled", None, "")
        except (ExportError, OSError) as exc:
            outcome = ("error", None, str(exc))
        except Exception as exc:
            outcome = ("error", None, f"{type(exc).__name__}: {exc}")
        else:
            outcome = ("success", str(written), "")
        self._finish_export(outcome, table.row_count, fmt)
        return outcome

    def _finish_export(
        self, outcome: tuple[str, str | None, str], row_count: int, fmt: str
    ) -> None:
        self.export_running = False
        self.export_cancel_event = None
        status, written, message = outcome
        if status == "success" and written:
            self.log("success", f"已导出 {row_count} 行（{fmt.upper()}）到 {written}")
            self.notify(f"已导出 {row_count} 行到 {written}")
            self.config.export_dir = str(Path(written).parent)
            self.save_config()
        elif status == "cancelled":
            self.log("info", "导出已取消；未写入目标文件")
            self.notify("导出已取消；未写入目标文件。")
        else:
            self.log("error", f"导出失败: {message}")
            self.notify(message)

    def cancel_export(self) -> None:
        if self.export_cancel_event is not None:
            self.export_cancel_event.set()

    # -------------------------------------------------------------- symbols
    def toggle_download_symbols(self, enabled: bool) -> None:
        if self.engine != ENGINE_VOL3 or self.job_running:
            return
        self.download_symbols = bool(enabled)
        if self.download_symbols:
            self.log(
                "warning",
                "符号下载模式（本次会话）: 已开启；仅主要支持 Windows PDB，退出后恢复启动设置",
            )
            self.notify("本次会话已允许符号联网下载（不写入配置）。")
        else:
            self.log("info", "符号下载模式（本次会话）: 已关闭；恢复离线模式，退出后恢复启动设置")
            self.notify("本次会话已切回离线模式（不写入配置）。")
        self.refresh_image_info()

    def refresh_symbols_status(self) -> SymbolStatus | None:
        try:
            self.symbol_manager.invalidate_cache()
            status = self.symbol_manager.status(self.detection)
        except Exception as exc:
            self.log("warning", f"扫描符号目录失败: {type(exc).__name__}: {exc}")
            return None
        if self.engine != ENGINE_VOL3:
            return None
        self.symbol_status = status
        self.refresh_image_info()
        self.log("info", f"符号目录扫描完成: {status.summary}")
        if self.detection.os != "unknown" and not status.has_symbols:
            self.log(
                "info",
                self.symbol_manager.missing_hint(
                    self.detection, status, download_enabled=self.download_symbols
                ),
            )
        return status

    @staticmethod
    def validate_symbol_dirs_text(text: str) -> tuple[list[str], list[str]]:
        entries: list[str] = []
        errors: list[str] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            path = Path(value).expanduser()
            if not path.is_dir():
                errors.append(f"第 {line_number} 行不是目录: {value}")
                continue
            if not os.access(path, os.R_OK | os.X_OK):
                errors.append(f"第 {line_number} 行目录不可读: {value}")
                continue
            entries.append(str(path))
        return normalize_symbol_dirs(entries), errors

    def apply_symbol_dirs(self, dirs: Sequence[str]) -> bool:
        normalized = normalize_symbol_dirs(dirs)
        if normalized == self.config.symbol_dirs:
            return False
        self.config.symbol_dirs = normalized
        self.symbol_manager.set_symbol_dirs(normalized)
        self.service.configure_symbols(normalized)
        self.save_config()
        self.log("info", "符号目录已更新: " + (", ".join(normalized) or "（仅使用内置目录）"))
        return True

    def toggle_logs(self) -> bool:
        self.show_logs = not self.show_logs
        self.config.show_logs = self.show_logs
        self.save_config()
        if self.show_logs:
            self.log("info", "日志面板已显示")
        return self.show_logs
