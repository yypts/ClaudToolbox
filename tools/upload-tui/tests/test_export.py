from __future__ import annotations

import pytest

from upload_tui.core.export import (
    EXPORT_FORMAT_LABELS,
    write_export_text,
)
from upload_tui.gui.dialogs import ExportDialog


def test_write_export_text_creates_utf8_file_and_parent(tmp_path):
    target = tmp_path / "nested" / "dir" / "skeleton.txt"
    content = "文件名: shell.php\n内容: {PAYLOAD}\n动态: __PARAM__\n"
    written = write_export_text(target, content)
    assert written == target.resolve()
    assert target.read_text(encoding="utf-8") == content


def test_write_export_text_refuses_overwrite_unless_allowed(tmp_path):
    target = tmp_path / "existing.txt"
    target.write_text("old", encoding="utf-8")
    with pytest.raises(FileExistsError, match="允许覆盖"):
        write_export_text(target, "new")
    assert target.read_text(encoding="utf-8") == "old"
    written = write_export_text(target, "new", allow_overwrite=True)
    assert written == target.resolve()
    assert target.read_text(encoding="utf-8") == "new"


def test_write_export_text_rejects_empty_and_directory_paths(tmp_path):
    with pytest.raises(ValueError, match="不能为空"):
        write_export_text("   ", "content")
    with pytest.raises(IsADirectoryError):
        write_export_text(tmp_path, "content")


def test_export_dialog_contains_expected_formats():
    assert isinstance(ExportDialog, type)
    for key in ("preview", "content", "payload", "request", "config", "webshell"):
        assert key in EXPORT_FORMAT_LABELS
