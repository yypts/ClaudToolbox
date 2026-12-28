"""Explicit, user-confirmed text export helpers (pure logic + single writer).

The export dialog is the only place in the running application where
user-provided content is written to disk.  It writes UTF-8 text to the path
entered by the user, never opens the result, never uploads it and never
executes it.
"""

from __future__ import annotations

import os
from pathlib import Path

EXPORT_FORMAT_LABELS: dict[str, str] = {
    "preview": "当前变体预览（完整文本）",
    "content": "载荷内容骨架（文本）",
    "payload": "载荷文件骨架（含魔数转义前缀）",
    "request": "HTTP 请求骨架（文本）",
    "config": "配置阶段骨架（文本）",
    "htaccess": ".htaccess 文件骨架（当前配置生成器）",
    "webshell": "马骨架（当前生成器）",
}
EXPORT_FORMAT_ORDER = [
    "preview",
    "content",
    "payload",
    "request",
    "config",
    "htaccess",
    "webshell",
]
DEFAULT_EXPORT_NAME = "upload-tui-export.txt"


def _export_base_dir() -> Path:
    override = os.environ.get("CLAUD_TOOLBOX_EXPORT_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.cwd()


def write_export_text(path: str | Path, text: str, *, allow_overwrite: bool = False) -> Path:
    """Write a UTF-8 text file chosen by the user.

    Raises:
        ValueError: empty path.
        FileExistsError: target exists and ``allow_overwrite`` is false.
        IsADirectoryError: target resolves to a directory.
        OSError: any filesystem failure.
    """
    raw = str(path).strip()
    if not raw:
        raise ValueError("导出路径不能为空。")
    target = Path(raw).expanduser()
    if not target.is_absolute():
        target = _export_base_dir() / target
    if target.exists() and target.is_dir():
        raise IsADirectoryError("目标路径是一个目录，请填写文件名。")
    if (target.exists() or target.is_symlink()) and not allow_overwrite:
        raise FileExistsError("目标文件已存在；勾选“允许覆盖已有文件”后再导出。")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target.resolve()


def prepare_export_dialog(
    contents: dict[str, str],
    *,
    default_format: str = "preview",
    default_filename: str = DEFAULT_EXPORT_NAME,
) -> tuple[dict[str, str], list[str], str, str]:
    """Filter available export formats and resolve dialog defaults.

    Returns ``(available_contents, format_order, default_format, default_filename)``.
    Raises ``ValueError`` when nothing exportable is present.
    """
    available = {key: value for key, value in contents.items() if key in EXPORT_FORMAT_LABELS}
    if not available:
        raise ValueError("没有可导出的内容。")
    order = [key for key in EXPORT_FORMAT_ORDER if key in available]
    if default_format not in available:
        default_format = order[0]
    filename = default_filename or DEFAULT_EXPORT_NAME
    return available, order, default_format, filename


def format_options(order: list[str]) -> list[tuple[str, str]]:
    """Return ``(label, format_id)`` pairs in display order."""
    return [(EXPORT_FORMAT_LABELS[key], key) for key in order]


def resolve_export_path(raw: str, fallback_name: str = DEFAULT_EXPORT_NAME) -> Path:
    """Resolve a user-entered path relative to the current working directory."""
    value = raw.strip()
    if not value:
        return _export_base_dir() / fallback_name
    target = Path(value).expanduser()
    if not target.is_absolute():
        target = _export_base_dir() / target
    return target


def export_path_hint(raw: str, fallback_name: str = DEFAULT_EXPORT_NAME) -> str:
    """Human-readable hint shown under the export path entry."""
    if not raw.strip():
        return "未填写路径；请输入文件名或完整路径。"
    target = resolve_export_path(raw, fallback_name)
    hint = f"将写入：{target}"
    if target.exists() or target.is_symlink():
        hint += "  ·  目标已存在，覆盖需勾选“允许覆盖已有文件”"
    return hint


def export_preview_meta(format_id: str, text: str) -> str:
    """Summary line for the export preview textbox."""
    line_count = len(text.splitlines()) or 1
    label = EXPORT_FORMAT_LABELS.get(format_id, format_id)
    return f"{label} · {len(text)} 字符 · {line_count} 行 · UTF-8 纯文本；占位符保持原样。"
