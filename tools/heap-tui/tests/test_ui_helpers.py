from __future__ import annotations

import pytest

from heap_tui.editor_helpers import (
    fit_data_length,
    parse_fill_byte,
    parse_target_length,
    repeat_data_to_length,
)


def test_target_length_parsing():
    assert parse_target_length("") is None
    assert parse_target_length("   ") is None
    assert parse_target_length("0x40") == 0x40
    assert parse_target_length("64") == 64
    with pytest.raises(ValueError):
        parse_target_length("0x100001")


def test_fill_byte_parsing():
    assert parse_fill_byte("") == 0
    assert parse_fill_byte("00") == 0
    assert parse_fill_byte("0xff") == 0xFF
    with pytest.raises(ValueError):
        parse_fill_byte("0x100")


def test_fit_data_length_pads_and_truncates():
    assert fit_data_length(b"ABCD", 8) == b"ABCD\x00\x00\x00\x00"
    assert fit_data_length(b"ABCD", 8, 0xCC) == b"ABCD\xcc\xcc\xcc\xcc"
    assert fit_data_length(b"ABCDEF", 4) == b"ABCD"
    assert fit_data_length(b"ABCD", None) == b"ABCD"
    assert fit_data_length(b"", 0) == b""
    assert fit_data_length(b"", 3, 0x90) == b"\x90\x90\x90"


def test_repeat_data_to_length_cycles_content_or_fill_byte():
    assert repeat_data_to_length(b"AB", 7) == b"ABABABA"
    assert repeat_data_to_length(b"AB", 4) == b"ABAB"
    assert repeat_data_to_length(b"", 3, 0xFF) == b"\xff\xff\xff"
    assert repeat_data_to_length(b"AB", 0) == b""
