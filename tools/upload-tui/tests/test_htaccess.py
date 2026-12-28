from __future__ import annotations

from pathlib import Path

from upload_tui.core.registry import Registry
from upload_tui.htaccess import HtaccessGenerator, HtaccessSpec
from upload_tui.htaccess.generator import normalize_extension_tokens


def test_default_htaccess_skeleton_has_addtype_and_header():
    generator = HtaccessGenerator()
    result = generator.generate()
    assert result.filename == ".htaccess"
    assert result.has_content
    assert "AddType application/x-httpd-php .jpg" in result.content
    assert "authorized testing only" in result.content
    assert "SetHandler" not in result.content
    assert result.selected == ("AddType",)


def test_htaccess_combined_directives_and_placeholders():
    generator = HtaccessGenerator()
    result = generator.generate(
        HtaccessSpec(
            extension="jpg, png",
            handler="",
            add_handler=True,
            set_handler=True,
            auto_prepend=True,
            target_path="",
            use_ifmodule=True,
            header_comment=False,
        )
    )
    assert result.content.startswith("<IfModule mod_mime.c>")
    assert "AddType {HANDLER} .jpg .png" in result.content
    assert "AddHandler {HANDLER} .jpg .png" in result.content
    assert '<FilesMatch "\\.(jpg|png)$">' in result.content
    assert "php_value auto_prepend_file {TARGET_PATH}" in result.content
    assert "authorized testing only" not in result.content
    assert result.selected == ("AddType", "AddHandler", "SetHandler", "auto_prepend_file")


def test_bare_sethandler_and_empty_extension_placeholder():
    generator = HtaccessGenerator()
    bare = generator.generate(
        HtaccessSpec(
            extension="",
            add_type=False,
            set_handler=True,
            set_handler_filesmatch=False,
            header_comment=False,
        )
    )
    assert bare.content == "SetHandler application/x-httpd-php"
    scoped = generator.generate(
        HtaccessSpec(
            extension="",
            add_type=False,
            handler="",
            set_handler=True,
            set_handler_filesmatch=True,
            header_comment=False,
        )
    )
    assert '<FilesMatch "\\.({EXT})$">' in scoped.content
    assert "SetHandler {HANDLER}" in scoped.content


def test_no_selected_directives_does_not_invent_content():
    generator = HtaccessGenerator()
    result = generator.generate(HtaccessSpec(add_type=False, header_comment=False))
    assert result.content == ""
    assert not result.has_content
    assert result.selected == ()
    assert "未选择任何指令" in result.risk_note
    header_only = generator.generate(HtaccessSpec(add_type=False, header_comment=True))
    assert "authorized testing only" in header_only.content
    assert "AddType" not in header_only.content


def test_extension_normalization_and_registry_attachment(tmp_path):
    assert normalize_extension_tokens("") == ["{EXT}"]
    assert normalize_extension_tokens(".jpg, png  .php5") == ["jpg", "png", "php5"]
    registry = Registry(project_dir=tmp_path / "project", user_dir=tmp_path / "user")
    assert isinstance(registry.htaccess, HtaccessGenerator)
    assert registry.htaccess.filename == ".htaccess"
