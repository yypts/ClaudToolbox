"""Tests for the Volatility 2 integration layer and engine switching."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

from vol3_tui.config import AppConfig
from vol3_tui.vol2_service import (
    Volatility2Error,
    Volatility2NotConfigured,
    Volatility2Service,
    build_plugin_infos,
    build_vol2_argv,
    bundled_vol2_command,
    normalize_vol2_global_options,
    quick_plugins_for_vol2,
    run_vol2_plugin,
    vol2_advanced_specs,
)
from vol3_tui.workers import PluginJob

FAKE_VOL2 = Path(__file__).with_name("vol2_fake.py").absolute()


def _service() -> Volatility2Service:
    return Volatility2Service(python=sys.executable, path=str(FAKE_VOL2))


@pytest.fixture()
def synthetic_image(tmp_path):
    image = tmp_path / "synthetic.raw"
    image.write_bytes(
        b"Linux version 6.1.0-test (builder@host) #1 SMP PREEMPT\n" + b"\x00" * 4096
    )
    return image


def _wait_job(job: PluginJob) -> list:
    iterator = job.iter_events()
    try:
        return list(iterator)
    finally:
        iterator.close()


def test_vol2_resolution_errors_are_actionable(monkeypatch):
    monkeypatch.setattr(
        "vol3_tui.vol2_service.bundled_vol2_command", lambda: None
    )
    monkeypatch.setattr(
        "vol3_tui.vol2_service.shutil.which", lambda _name: None
    )
    with pytest.raises(Volatility2NotConfigured, match="未找到可用的 Volatility 2"):
        Volatility2Service()
    with pytest.raises(Volatility2NotConfigured, match="必须同时设置"):
        Volatility2Service(python=sys.executable)
    with pytest.raises(Volatility2NotConfigured, match="Volatility 2 脚本不存在"):
        Volatility2Service(
            python=sys.executable, path="/definitely/not/here/vol.py"
        )
    with pytest.raises(Volatility2NotConfigured, match="不存在"):
        Volatility2Service(command="/definitely/not/here/volatility")


def test_bundled_vol2_is_preferred_over_path_but_not_over_explicit_config(
    tmp_path, monkeypatch
):
    fake = tmp_path / "volatility_2.6_lin64_standalone"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(
        "vol3_tui.vol2_service.bundled_vol2_command", lambda: fake
    )
    monkeypatch.setattr(
        "vol3_tui.vol2_service.shutil.which",
        lambda _name: "/should/not/use/volatility",
    )

    bundled = Volatility2Service()
    assert bundled.using_bundled is True
    assert bundled.base_argv == (str(fake),)

    explicit = Volatility2Service(command=str(fake))
    assert explicit.using_bundled is False
    assert explicit.base_argv == (str(fake),)


def test_bundled_vol2_runtime_loads_lsadump_and_its_options():
    command = bundled_vol2_command()
    if command is None:
        pytest.skip("bundled Volatility 2 runtime is not available on this host")
    service = Volatility2Service()
    assert service.using_bundled is True
    assert service.base_argv == (str(command),)
    catalog = service.load_catalog()
    assert catalog.version.startswith("2")
    names = {plugin.name for plugin in catalog.plugins}
    assert {"lsadump", "hashdump", "cachedump"} <= names
    specs = service.parameter_specs("lsadump")
    assert [(spec.name, spec.kind) for spec in specs] == [
        ("sys-offset", "string"),
        ("sec-offset", "string"),
    ]


def test_vol2_catalog_and_option_help_parsing():
    service = _service()
    catalog = service.load_catalog()
    assert catalog.version == "2.6.1"
    assert "lsadump" in {plugin.name for plugin in catalog.plugins}
    assert catalog.profiles[:2] == ("Win7SP1x64", "Win10x64")
    assert catalog.failures and "fake_optional" in catalog.failures[0]

    lsadump = service.parameter_specs("lsadump")
    assert [(spec.name, spec.kind) for spec in lsadump] == [
        ("sys-offset", "string"),
        ("sec-offset", "string"),
    ]
    assert all(spec.optional for spec in lsadump)

    pslist = service.parameter_specs("pslist")
    assert [(spec.name, spec.kind) for spec in pslist] == [
        ("pid", "string"),
        ("physical-offset", "bool"),
    ]

    echo = service.parameter_specs("echo")
    assert [(spec.name, spec.kind) for spec in echo] == [
        ("token", "string"),
        ("flag", "bool"),
    ]
    # Cached metadata must still return a fresh list.
    assert echo is not service.parameter_specs("echo")


def test_vol2_plugin_metadata_and_quick_list():
    catalog = _service().load_catalog()
    infos = build_plugin_infos(
        {plugin.name: plugin.description for plugin in catalog.plugins}
    )
    by_key = {plugin.key: plugin for plugin in infos}
    assert by_key["lsadump"].os == "windows"
    assert by_key["lsadump"].quick_label == "LSA 密钥"
    assert by_key["linux_pslist"].os == "linux"
    assert by_key["mac_pslist"].os == "mac"
    quick = quick_plugins_for_vol2(infos, "windows")
    assert [plugin.key for plugin in quick] == ["pslist", "lsadump", "psxview"]
    assert len(quick_plugins_for_vol2(infos, "unknown")) >= len(quick)


def test_vol2_command_builder_never_accepts_global_or_injected_options(tmp_path):
    with pytest.raises(Volatility2Error):
        build_vol2_argv(
            base_argv=(),
            plugin_name="lsadump",
            parameters={},
            image_path="image.raw",
            output_path=tmp_path / "out.json",
        )
    with pytest.raises(Volatility2Error):
        build_vol2_argv(
            base_argv=("volatility",),
            plugin_name="lsadump",
            parameters={"write": True},
            image_path="image.raw",
            output_path=tmp_path / "out.json",
        )
    with pytest.raises(Volatility2Error):
        build_vol2_argv(
            base_argv=("volatility",),
            plugin_name="lsadump;touch /tmp/x",
            parameters={},
            image_path="image.raw",
            output_path=tmp_path / "out.json",
        )
    with pytest.raises(Volatility2Error):
        build_vol2_argv(
            base_argv=("volatility",),
            plugin_name="lsadump",
            parameters={"profile": "Win7SP1x64"},
            image_path="image.raw",
            output_path=tmp_path / "out.json",
        )

    argv = build_vol2_argv(
        base_argv=("volatility",),
        plugin_name="echo",
        parameters={
            "token": "a b;c",
            "flag": True,
            "disabled": False,
            "empty": "",
            "offset": "0x10",
        },
        image_path="image.raw",
        output_path=tmp_path / "out file.json",
        profile="Win7SP1x64",
    )
    assert argv[:8] == [
        "volatility",
        "--filename=image.raw",
        "--output=json",
        f"--output-file={tmp_path / 'out file.json'}",
        "--profile=Win7SP1x64",
        "echo",
        "--token=a b;c",
        "--flag",
    ]
    assert "--offset=0x10" in argv
    assert "--disabled" not in argv
    assert "--empty" not in argv


def test_vol2_advanced_global_options_are_normalized_and_built_safely():
    assert normalize_vol2_global_options(
        {
            "dtb": " 0x1000 ",
            "force": True,
            "kdbg": "   ",
            "shift": None,
            "physical_shift": "",
        }
    ) == {"dtb": "0x1000", "force": True}
    with pytest.raises(Volatility2Error, match="不允许"):
        normalize_vol2_global_options({"write": True})

    specs = vol2_advanced_specs({"dtb": "0x1000", "force": True})
    defaults = {spec.name: spec.default for spec in specs}
    assert defaults["dtb"] == "0x1000"
    assert defaults["force"] is True
    assert defaults["kdbg"] is None
    assert defaults["virtual_shift"] is None

    argv = build_vol2_argv(
        base_argv=("volatility",),
        plugin_name="echo",
        parameters={},
        image_path="image.raw",
        output_path="out.json",
        profile="Win7SP1x64",
        global_options={
            "dtb": " 0x1000 ",
            "kdbg": "",
            "force": True,
        },
    )
    assert argv == [
        "volatility",
        "--filename=image.raw",
        "--output=json",
        "--output-file=out.json",
        "--profile=Win7SP1x64",
        "--dtb=0x1000",
        "--force",
        "echo",
    ]
    with pytest.raises(Volatility2Error, match="不允许"):
        build_vol2_argv(
            base_argv=("volatility",),
            plugin_name="echo",
            parameters={},
            image_path="image.raw",
            output_path="out.json",
            global_options={"write": True},
        )


def test_vol2_worker_passes_global_options_through_payload(tmp_path):
    job = PluginJob(
        image_path=tmp_path / "image.raw",
        plugin_name="echo",
        parameters={},
        output_dir=tmp_path,
        engine="vol2",
        vol2_argv=(sys.executable, str(FAKE_VOL2)),
        vol2_profile="Win7SP1x64",
        vol2_global_options={"dtb": "0x1000", "force": True},
    )
    assert job._payload()["vol2_global_options"] == {
        "dtb": "0x1000",
        "force": True,
    }
    job.start()
    events = _wait_job(job)
    result = events[-1].data
    rows = dict(result.rows)
    assert rows["dtb"] == '"0x1000"'
    assert rows["force"] == "true"


def test_vol2_worker_runs_fake_cli_and_formats_bytes(tmp_path):
    job = PluginJob(
        image_path=tmp_path / "image.raw",
        plugin_name="lsadump",
        parameters={"sys-offset": "0x1000"},
        output_dir=tmp_path,
        engine="vol2",
        vol2_argv=(sys.executable, str(FAKE_VOL2)),
        vol2_profile="Win7SP1x64",
    )
    payload = job._payload()
    assert payload["engine"] == "vol2"
    assert payload["vol2_argv"] == [sys.executable, str(FAKE_VOL2)]
    assert payload["vol2_profile"] == "Win7SP1x64"
    job.start()
    events = _wait_job(job)
    assert job.finished is True
    assert [event.kind for event in events].count("result") == 1
    result = events[-1].data
    assert result.columns == ["Item", "Data (hex)", "Data (ASCII)"]
    assert result.rows[0][0] == "DefaultPassword"
    assert "Hello." in result.rows[0][2]
    assert "Hello." not in result.rows[0][1]
    assert result.rows[1][1] == "01 02 03 04"
    assert result.rows[1][2] == "...."
    logs = [event.message for event in events if event.kind == "log"]
    assert any("running fake plugin lsadump" in message for message in logs)


def test_vol2_worker_reports_error_and_cancellation(tmp_path):
    failing = PluginJob(
        image_path=tmp_path / "image.raw",
        plugin_name="fail",
        parameters={},
        output_dir=tmp_path,
        engine="vol2",
        vol2_argv=(sys.executable, str(FAKE_VOL2)),
    )
    failing.start()
    events = _wait_job(failing)
    error = events[-1]
    assert error.kind == "error"
    assert error.data.needs_symbols is False
    assert "Volatility 2 插件 fail 执行失败" in error.data.message
    assert "simulated Vol2 failure" in error.data.message

    slow = PluginJob(
        image_path=tmp_path / "image.raw",
        plugin_name="slow",
        parameters={},
        output_dir=tmp_path,
        engine="vol2",
        vol2_argv=(sys.executable, str(FAKE_VOL2)),
    )
    slow.start()
    iterator = slow.iter_events()
    first = next(iterator)
    assert first.kind == "progress"
    started = time.monotonic()
    slow.cancel()
    remaining = list(iterator)
    assert remaining[-1].kind == "cancelled"
    assert time.monotonic() - started < 4.0
    assert slow.finished is True


def test_vol2_run_function_parameter_forwarding(tmp_path):
    table = run_vol2_plugin(
        base_argv=(sys.executable, str(FAKE_VOL2)),
        plugin_name="echo",
        parameters={"token": "abc", "flag": True},
        image_path=tmp_path / "image.raw",
        profile="WinXPSP2x86",
        output_dir=tmp_path,
        global_options={"dtb": "0x1000", "force": True},
    )
    assert table.columns == ["Option", "Value"]
    assert dict(table.rows) == {
        "dtb": '"0x1000"',
        "flag": "true",
        "force": "true",
        "token": '"abc"',
    }
