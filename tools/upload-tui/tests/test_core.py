from __future__ import annotations

from dataclasses import replace

from upload_tui.core.model import UploadPayload
from upload_tui.core.pipeline import run_pipeline
from upload_tui.core.recommender import conflict_warnings, recommend
from upload_tui.core.request_builder import build_request_skeleton, render_request_template
from upload_tui.core.selfcheck import run_self_check
from upload_tui.core.utils import escape_bytes, parse_escaped_bytes


def _pipe(registry, ids, **kwargs):
    return run_pipeline(
        UploadPayload(**kwargs), [registry.transforms[item] for item in ids]
    )


def test_registry_minimum_counts_and_no_warnings(registry):
    assert len(registry.transforms) >= 55
    assert len(registry.assumptions) >= 20
    assert len(registry.strategies) >= 12
    assert len(registry.templates) >= 60
    assert len(registry.notes_for([], "php")) >= 8
    assert registry.warnings == []


def test_every_builtin_transform_is_a_pure_payload_copy(registry):
    base = UploadPayload()
    snapshot = replace(base, staged_files=list(base.staged_files), race_steps=list(base.race_steps))
    for transform in registry.transforms.values():
        result = transform.transform_fn(base)
        assert isinstance(result, UploadPayload)
        assert result is not base
    assert base == snapshot
    assert len(registry.transforms) == 79


def test_case_and_double_extension_chain(registry):
    first = _pipe(registry, ["ext_case_mix"])
    assert first.variant.filename == "shell.PHP"
    second = _pipe(registry, ["ext_case_mix", "ext_double_append_image"])
    assert second.variant.filename == "shell.PHP.jpg"
    assert second.variant.transform_chain == ["ext_case_mix", "ext_double_append_image"]
    assert [step.transform_id for step in second.steps] == second.variant.transform_chain
    assert second.steps[0].input_payload.filename == "shell.php"
    assert second.steps[0].output_payload.filename == "shell.PHP"


def test_removing_middle_step_recomputes_following(registry):
    result = _pipe(registry, ["ext_case_mix", "ext_double_append_image", "ct_image_jpeg"])
    without = result.without_step(1)
    assert without.variant.transform_chain == ["ext_case_mix", "ct_image_jpeg"]
    assert without.variant.filename == "shell.PHP"
    assert without.variant.content_type == "image/jpeg"


def test_config_skeleton_and_two_stage_apache_strategy(registry):
    single = _pipe(registry, ["config_htaccess_addtype"])
    assert "AddType application/x-httpd-php .jpg" in single.variant.content_template
    assert 'filename=".htaccess"' in single.variant.request_skeleton
    assert "AddType application/x-httpd-php .jpg" in single.variant.request_skeleton
    assert 'filename="shell.php"' not in single.variant.request_skeleton

    chain = registry.strategies["apache_htaccess"].chain
    staged = _pipe(registry, chain)
    assert staged.variant.filename == "shell.jpg"
    assert staged.variant.content_type == "image/jpeg"
    text = staged.variant.request_skeleton
    assert 'filename=".htaccess"' in text
    assert 'filename="shell.jpg"' in text
    assert "AddType application/x-httpd-php .jpg" in text
    assert "{PAYLOAD}" in text
    assert "提交" not in text and "uploaded" not in text.lower()


def test_image_whitelist_strategy_request(registry):
    result = _pipe(registry, registry.strategies["image_whitelist_magic"].chain)
    assert result.variant.filename == "shell.php.jpg"
    assert result.variant.content_type == "image/jpeg"
    assert "multipart/form-data" in result.variant.request_skeleton
    assert "GIF89a{PAYLOAD}" in result.variant.request_skeleton
    assert "Content-Disposition: form-data" in result.variant.request_skeleton


def test_race_sequence_only(registry):
    result = _pipe(registry, registry.strategies["race_basic"].chain)
    assert result.variant.request_skeleton.startswith("# 竞争条件操作序列骨架")
    assert "1. " in result.variant.request_skeleton
    assert "3. " in result.variant.request_skeleton
    assert "竞争条件需人工在授权环境中验证" in result.variant.risk_note
    assert "#!/" not in result.variant.request_skeleton


def test_request_contexts_and_placeholder_protection(registry):
    base = UploadPayload(content_template="{PAYLOAD}", magic_prefix=b"GIF89a")
    raw = build_request_skeleton(replace(base, target_context="raw"))
    json_body = build_request_skeleton(replace(base, target_context="json"))
    encoded = build_request_skeleton(replace(base, target_context="base64"))
    assert "{PAYLOAD}" in raw and "GIF89a{PAYLOAD}" in raw
    assert '"filename": "shell.php"' in json_body
    assert "{PAYLOAD}" in json_body
    assert "content_base64=base64(GIF89a{PAYLOAD})" in encoded
    rendered = render_request_template("A {FILENAME} {PAYLOAD}", replace(base, filename="shell.PHP"))
    assert rendered == "A shell.PHP {PAYLOAD}"


def test_recommendations_and_conflicts(registry):
    ext = recommend(registry, ["ext_blacklist_php"], "php", [])
    ids = [item.transform.id for item in ext.items][:24]
    assert {"ext_case_mix", "ext_alt_phtml", "ext_double_append_image", "ext_ntfs_ads", "ext_semicolon"} <= set(ids)
    ct = recommend(registry, ["content_type_only"], "php", [])
    assert any(item.transform.id.startswith("ct_") for item in ct.items[:8])
    both = recommend(registry, ["content_type_only", "ext_blacklist_php"], "php", [])
    assert any("过度约束" in warning.message for warning in both.warnings)
    conflict = conflict_warnings(registry, ["image_rerender"], ["magic_gif_prefix"])
    assert any("二次渲染会移除魔术字节" in warning.message for warning in conflict)


def test_parser_threshold_and_notes_filtering(registry):
    assert len(registry.notes_for([], "php")) >= 8
    apache = registry.notes_for(["apache_only"], "apache")
    assert {"apache_multi_extension", "apache_mod_mime", "apache_allowoverride"} <= {n.id for n in apache}
    iis = registry.notes_for(["iis_only"], "iis")
    assert {"iis_semicolon_truncation", "iis_ntfs_data_stream"} <= {n.id for n in iis}
    assert "nginx_fastcgi_split_path_info" not in {n.id for n in apache}


def test_utils_escape_roundtrip():
    value = b"GIF89a\x89PNG\r\n\x1a\n"
    escaped = escape_bytes(value)
    assert "GIF89a" in escaped
    assert parse_escaped_bytes(escaped) == value
    assert parse_escaped_bytes(r"\xFF\xD8\xFF\xE0") == b"\xff\xd8\xff\xe0"


def test_bundled_self_check(registry):
    failures = [result for result in run_self_check(registry) if not result.passed]
    assert failures == []
